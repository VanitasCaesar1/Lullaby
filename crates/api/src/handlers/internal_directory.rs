//! The machine directory: a machine client provisions organizations, memberships and global
//! roles by id (`docs/src/advanced/machine-clients.md`). Every change reaches the token claims
//! and, when the OpenFGA mirror is on, its queue (`authz_sync.rs`) as a console change would. Every call is
//! idempotent: repeating it changes nothing and audits nothing.
//!
//! Scope `directory:write`:
//! - `POST /internal/organizations` `{id?, name, slug, kind, parent_id?}`: `201 {id}`; `200 {id}`
//!   when the organization (by `id`, or by `slug` when no `id` is sent) already exists with that
//!   name and parent; `409` when it exists with another name or parent, or the slug belongs to
//!   another organization. `parent_id` puts it under an existing active organization:
//!   `404 parent_not_found`, `409 parent_not_active`. `kind` is `organization`, `department` or
//!   `team`. The caller's
//!   `id` lets it keep its own key for the organization. The organization has no owner user
//!   (`owner_id` nil); memberships follow through the next route.
//! - `PUT /internal/organizations/:id/members/:user_id` `{role: owner|admin|member,
//!   template_roles: [..]}`: the whole membership, `role` plus the organization's own template
//!   roles by name; `200 {authz_version}`. A missing membership is added as `active`; an
//!   existing one keeps its status.
//! - `DELETE /internal/organizations/:id/members/:user_id`: `204`, also when there was none.
//!
//! Scope `directory:read` (or `directory:write`):
//! - `GET /internal/users/:id/memberships`: `{orgs: [{id, kind, role, status,
//!   template_roles}], global_roles}`.
//!
//! Scope `global_roles:write`:
//! - `PUT /internal/users/:id/global-roles` `{add: [..], remove: [..]}`: any global role (a
//!   `roles` row with no organization type); an unknown name is `400 unknown_role`.
//!   `200 {roles, authz_version}`. Global roles are token claims for the apps; they grant no
//!   right in this service's console.
//!
//! Bulk forms (each is one request in the directory bucket, its items count against a
//! per-client 5,000 a minute): `POST /internal/users/global-roles/bulk`
//! `{items: [{user_id, add, remove}]}` (scope `global_roles:write`; each item its own
//! transaction) and `POST /internal/users/memberships/bulk` `{user_ids}` (scope as the single
//! read). 1 to 500 items.
//!
//! Errors are `{"error": "<code>", "message": "<fixed text>"}`. Logs carry the client id and
//! the ids, never a name, email or phone. A failed audit write after a committed change is
//! logged, not returned: the caller would retry into a no-op.

use axum::{
    extract::{rejection::JsonRejection, Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use lullaby_common::audit::{key, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::{MemberRole, Organization, OrganizationKind, OrganizationStatus};
use lullaby_storage::{GlobalRolesChange, SeatPut};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::middleware::ServiceClient;
use crate::AppState;

const MAX_NAME: usize = 200;
const MAX_SLUG: usize = 100;
const MAX_ROLE_NAME: usize = 64;
const MAX_ROLES: usize = 16;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateOrganizationRequest {
    #[serde(default)]
    id: Option<Uuid>,
    name: String,
    slug: String,
    kind: String,
    /// The organization it belongs to (an existing, active one).
    #[serde(default)]
    parent_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutSeatRequest {
    role: String,
    #[serde(default)]
    template_roles: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlobalRolesRequest {
    #[serde(default)]
    add: Vec<String>,
    #[serde(default)]
    remove: Vec<String>,
}

#[derive(Debug)]
pub enum DirectoryError {
    InvalidRequest(&'static str),
    UnknownRole(String),
    NotFound(&'static str, &'static str),
    Conflict(&'static str, &'static str),
    Internal,
}

impl IntoResponse for DirectoryError {
    fn into_response(self) -> Response {
        let (status, body) = match self {
            Self::InvalidRequest(message) => (
                StatusCode::BAD_REQUEST,
                json!({"error": "invalid_request", "message": message}),
            ),
            Self::UnknownRole(role) => {
                tracing::info!(role = %role, "Directory call named an unknown role");
                (
                    StatusCode::BAD_REQUEST,
                    json!({"error": "unknown_role", "message": "No such role"}),
                )
            }
            Self::NotFound(code, message) => (
                StatusCode::NOT_FOUND,
                json!({"error": code, "message": message}),
            ),
            Self::Conflict(code, message) => (
                StatusCode::CONFLICT,
                json!({"error": code, "message": message}),
            ),
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": "internal_error", "message": "Internal error"}),
            ),
        };
        (status, Json(body)).into_response()
    }
}

pub(super) fn storage_error(what: &'static str, e: lullaby_common::Error) -> DirectoryError {
    tracing::error!(error = %e, step = what, "Internal directory call failed");
    DirectoryError::Internal
}

pub(super) fn parse_id(raw: &str, message: &'static str) -> Result<Uuid, DirectoryError> {
    match Uuid::parse_str(raw) {
        Ok(id) if !id.is_nil() => Ok(id),
        _ => Err(DirectoryError::InvalidRequest(message)),
    }
}

fn valid_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= MAX_SLUG
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b))
}

fn checked_role_names(names: &[String]) -> Result<(), DirectoryError> {
    if names.len() > MAX_ROLES {
        return Err(DirectoryError::InvalidRequest("too many roles"));
    }
    if names.iter().any(|n| {
        n.is_empty()
            || n.len() > MAX_ROLE_NAME
            || !n.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
    }) {
        return Err(DirectoryError::InvalidRequest(
            "role names are lowercase letters and underscores",
        ));
    }
    Ok(())
}

pub(super) async fn audit(
    state: &AppState,
    client: &ServiceClient,
    headers: &HeaderMap,
    event: AuditEvent,
) {
    let event = event.context_from(None, None, super::consents::request_id(headers).as_deref());
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(error = %e, client_id = %client.0, "Failed to audit a directory change");
    }
}

async fn authz_version(state: &AppState, user_id: Uuid) -> Result<i64, DirectoryError> {
    state
        .storage
        .authz_outbox()
        .authz_version(user_id)
        .await
        .map_err(|e| storage_error("read authz_version", e))
}

/// The organization as it stands answers a create: the same name under the same parent is the
/// same organization.
fn existing_answer(
    org: &Organization,
    name: &str,
    parent_id: Option<Uuid>,
    by_id: bool,
) -> Result<Response, DirectoryError> {
    if org.name == name && org.parent_id == parent_id {
        Ok((StatusCode::OK, Json(json!({"id": org.id}))).into_response())
    } else if by_id {
        Err(DirectoryError::Conflict(
            "organization_conflict",
            "An organization with this id exists with another name or parent",
        ))
    } else {
        Err(DirectoryError::Conflict(
            "slug_already_taken",
            "Slug already taken",
        ))
    }
}

/// POST /internal/organizations
pub async fn create_organization(
    State(state): State<AppState>,
    Extension(client): Extension<ServiceClient>,
    headers: HeaderMap,
    body: Result<Json<CreateOrganizationRequest>, JsonRejection>,
) -> Result<Response, DirectoryError> {
    let Json(req) = body.map_err(|_| DirectoryError::InvalidRequest("invalid body"))?;
    let name = req.name.trim().to_string();
    if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(DirectoryError::InvalidRequest(
            "name must be 1 to 200 characters",
        ));
    }
    if !valid_slug(&req.slug) {
        return Err(DirectoryError::InvalidRequest(
            "slug must be 1 to 100 of a-z, 0-9, -, _ and .",
        ));
    }
    let kind = OrganizationKind::parse(&req.kind).ok_or(DirectoryError::InvalidRequest(
        "kind is not an organization kind",
    ))?;
    if req.id.is_some_and(|id| id.is_nil()) {
        return Err(DirectoryError::InvalidRequest("id must not be nil"));
    }
    if let Some(parent_id) = req.parent_id {
        if parent_id.is_nil() || Some(parent_id) == req.id {
            return Err(DirectoryError::InvalidRequest(
                "parent_id must be another organization",
            ));
        }
    }

    let store = state.storage.organizations();
    let lookup = || async {
        match req.id {
            Some(id) => store.get_organization(id).await,
            None => store.get_organization_by_slug(&req.slug).await,
        }
    };
    if let Some(org) = lookup()
        .await
        .map_err(|e| storage_error("read organization", e))?
    {
        return existing_answer(&org, &name, req.parent_id, req.id.is_some());
    }
    if let Some(parent_id) = req.parent_id {
        match store
            .get_organization(parent_id)
            .await
            .map_err(|e| storage_error("read parent organization", e))?
        {
            None => {
                return Err(DirectoryError::NotFound(
                    "parent_not_found",
                    "No such parent organization",
                ))
            }
            Some(parent) if parent.status != OrganizationStatus::Active => {
                return Err(DirectoryError::Conflict(
                    "parent_not_active",
                    "The parent organization is not active",
                ))
            }
            Some(_) => {}
        }
    }

    let mut org = Organization::new(name.clone(), req.slug.clone(), Uuid::nil());
    if let Some(id) = req.id {
        org.id = id;
    }
    org.kind = kind;
    let created = match req.parent_id {
        Some(parent_id) => store.create_child(parent_id, &org).await.map(|_| ()),
        None => store.create_organization(&org).await,
    };
    match created {
        Ok(()) => {}
        // A unique violation: the id or the slug was taken meanwhile. Under a parent it can also
        // be the parent archived or the tree too deep meanwhile; both answer as a taken slug
        // would not, so they are told apart below.
        Err(lullaby_common::Error::Validation(message)) => {
            if let Some(found) = lookup()
                .await
                .map_err(|e| storage_error("read organization", e))?
            {
                return existing_answer(&found, &name, req.parent_id, req.id.is_some());
            }
            if req.parent_id.is_some() && !message.to_ascii_lowercase().contains("slug") {
                tracing::info!(client_id = %client.0, reason = %message, "Child organization refused");
                return Err(DirectoryError::Conflict(
                    "parent_not_active",
                    "The parent organization cannot take this organization",
                ));
            }
            return Err(DirectoryError::Conflict(
                "slug_already_taken",
                "Slug already taken",
            ));
        }
        Err(e) => return Err(storage_error("create organization", e)),
    }

    audit(
        &state,
        &client,
        &headers,
        AuditEvent::new(key::ORGANIZATION_CREATED)
            .actor(AuditActor::client(&client.0))
            .target(AuditTarget::new("organization", org.id))
            .org(org.id)
            .metadata(json!({
                "kind": kind.as_str(),
                "parent_id": req.parent_id,
                "requested_via": "internal",
            })),
    )
    .await;
    tracing::info!(client_id = %client.0, organization_id = %org.id, kind = kind.as_str(), "Organization created by a machine client");
    Ok((StatusCode::CREATED, Json(json!({"id": org.id}))).into_response())
}

/// PUT /internal/organizations/:id/members/:user_id
pub async fn put_membership(
    State(state): State<AppState>,
    Extension(client): Extension<ServiceClient>,
    headers: HeaderMap,
    Path((org_id, user_id)): Path<(String, String)>,
    body: Result<Json<PutSeatRequest>, JsonRejection>,
) -> Result<Json<Value>, DirectoryError> {
    let org_id = parse_id(&org_id, "organization id must be a UUID")?;
    let user_id = parse_id(&user_id, "user_id must be a UUID")?;
    let Json(req) = body.map_err(|_| DirectoryError::InvalidRequest("invalid body"))?;
    let role = match req.role.as_str() {
        "owner" => MemberRole::Owner,
        "admin" => MemberRole::Admin,
        "member" => MemberRole::Member,
        _ => {
            return Err(DirectoryError::InvalidRequest(
                "role must be owner, admin or member",
            ))
        }
    };
    checked_role_names(&req.template_roles)?;

    let outcome = state
        .storage
        .directory()
        .put_seat(org_id, user_id, role, &req.template_roles)
        .await
        .map_err(|e| storage_error("put seat", e))?;
    match outcome {
        SeatPut::Applied { changed } => {
            if changed {
                let mut template_roles = req.template_roles.clone();
                template_roles.sort();
                template_roles.dedup();
                audit(
                    &state,
                    &client,
                    &headers,
                    AuditEvent::new(key::ORGANIZATION_MEMBERSHIP_UPDATED)
                        .actor(AuditActor::client(&client.0))
                        .target(AuditTarget::new("user", user_id))
                        .org(org_id)
                        .metadata(json!({
                            "role": req.role,
                            "template_roles": template_roles,
                            "requested_via": "internal",
                        })),
                )
                .await;
                tracing::info!(client_id = %client.0, organization_id = %org_id, user_id = %user_id, role = %req.role, "Membership set by a machine client");
            }
            Ok(Json(
                json!({"authz_version": authz_version(&state, user_id).await?}),
            ))
        }
        SeatPut::NoSuchOrganization => Err(DirectoryError::NotFound(
            "organization_not_found",
            "No such organization",
        )),
        SeatPut::NoSuchUser => Err(DirectoryError::NotFound(
            "user_not_found",
            "No such identity",
        )),
        SeatPut::UnknownTemplateRole(name) => Err(DirectoryError::UnknownRole(name)),
        SeatPut::DirectoryAuthoritativeOwner => Err(DirectoryError::Conflict(
            "directory_authoritative_owner",
            "The organization's identity provider decides its members: an owner is made from the console",
        )),
    }
}

/// DELETE /internal/organizations/:id/members/:user_id
pub async fn remove_membership(
    State(state): State<AppState>,
    Extension(client): Extension<ServiceClient>,
    headers: HeaderMap,
    Path((org_id, user_id)): Path<(String, String)>,
) -> Result<StatusCode, DirectoryError> {
    let org_id = parse_id(&org_id, "organization id must be a UUID")?;
    let user_id = parse_id(&user_id, "user_id must be a UUID")?;
    let removed = state
        .storage
        .directory()
        .remove_seat(org_id, user_id)
        .await
        .map_err(|e| storage_error("remove seat", e))?;
    if removed {
        audit(
            &state,
            &client,
            &headers,
            AuditEvent::new(key::ORGANIZATION_MEMBERSHIP_UPDATED)
                .actor(AuditActor::client(&client.0))
                .target(AuditTarget::new("user", user_id))
                .org(org_id)
                .metadata(json!({"removed": true, "requested_via": "internal"})),
        )
        .await;
        tracing::info!(client_id = %client.0, organization_id = %org_id, user_id = %user_id, "Membership removed by a machine client");
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Grant `add` and revoke `remove` for one user: the part of the global-roles routes after the
/// role names are checked. Audits and logs a change.
/// Returns the roles the user holds now and their `authz_version`.
async fn apply_global_roles(
    state: &AppState,
    client: &ServiceClient,
    headers: &HeaderMap,
    user_id: Uuid,
    add: &[String],
    remove: &[String],
) -> Result<(Vec<String>, i64), DirectoryError> {
    if add.iter().any(|n| remove.contains(n)) {
        return Err(DirectoryError::InvalidRequest(
            "a role cannot be both added and removed",
        ));
    }

    let outcome = state
        .storage
        .directory()
        .change_global_roles(user_id, add, remove, None)
        .await
        .map_err(|e| storage_error("change global roles", e))?;
    match outcome {
        GlobalRolesChange::Applied { roles, changed } => {
            if changed {
                audit(
                    state,
                    client,
                    headers,
                    AuditEvent::new(key::USER_ROLE_UPDATED)
                        .actor(AuditActor::client(&client.0))
                        .target(AuditTarget::new("user", user_id))
                        .metadata(json!({
                            "added": add,
                            "removed": remove,
                            "requested_via": "internal",
                        })),
                )
                .await;
                tracing::info!(client_id = %client.0, user_id = %user_id, "Global roles changed by a machine client");
            }
            Ok((roles, authz_version(state, user_id).await?))
        }
        GlobalRolesChange::NoSuchUser => Err(DirectoryError::NotFound(
            "user_not_found",
            "No such identity",
        )),
        GlobalRolesChange::UnknownRole(name) => Err(DirectoryError::UnknownRole(name)),
    }
}

/// PUT /internal/users/:id/global-roles
pub async fn put_global_roles(
    State(state): State<AppState>,
    Extension(client): Extension<ServiceClient>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    body: Result<Json<GlobalRolesRequest>, JsonRejection>,
) -> Result<Json<Value>, DirectoryError> {
    let user_id = parse_id(&user_id, "user_id must be a UUID")?;
    let Json(req) = body.map_err(|_| DirectoryError::InvalidRequest("invalid body"))?;
    checked_role_names(&req.add)?;
    checked_role_names(&req.remove)?;
    let (roles, version) =
        apply_global_roles(&state, &client, &headers, user_id, &req.add, &req.remove).await?;
    Ok(Json(json!({"roles": roles, "authz_version": version})))
}

/// The most items one bulk call may carry.
pub const MAX_BULK_ITEMS: usize = 500;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BulkGlobalRolesItem {
    user_id: Uuid,
    #[serde(default)]
    add: Vec<String>,
    #[serde(default)]
    remove: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BulkGlobalRolesRequest {
    items: Vec<BulkGlobalRolesItem>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BulkMembershipsRequest {
    user_ids: Vec<Uuid>,
}

/// Charge a bulk call's items to the client's per-minute budget: `429` with `Retry-After` when
/// they would pass it (nothing is charged then).
async fn spend_items(
    state: &AppState,
    client: &ServiceClient,
    items: usize,
) -> Result<(), Response> {
    let key = format!("directory_items:{}", client.0);
    if state
        .directory_items_limiter
        .spend_shared(&state.cache, &key, items)
        .await
    {
        return Ok(());
    }
    tracing::warn!(client_id = %client.0, items, "Directory bulk item budget exceeded");
    Err(crate::ratelimit::too_many(
        state.directory_items_limiter.retry_after_secs(),
    ))
}

/// POST /internal/users/global-roles/bulk
///
/// Each item is the single route's call, in its own transaction, in request order; an item
/// that fails does not undo the others.
pub async fn bulk_global_roles(
    State(state): State<AppState>,
    Extension(client): Extension<ServiceClient>,
    headers: HeaderMap,
    body: Result<Json<BulkGlobalRolesRequest>, JsonRejection>,
) -> Result<Response, DirectoryError> {
    let Json(req) = body.map_err(|_| DirectoryError::InvalidRequest("invalid body"))?;
    if req.items.is_empty() || req.items.len() > MAX_BULK_ITEMS {
        return Err(DirectoryError::InvalidRequest("items must hold 1 to 500"));
    }
    let mut seen = std::collections::HashSet::with_capacity(req.items.len());
    if !req.items.iter().all(|item| seen.insert(item.user_id)) {
        return Err(DirectoryError::InvalidRequest(
            "user_id must be unique within the request",
        ));
    }
    if let Err(refused) = spend_items(&state, &client, req.items.len()).await {
        return Ok(refused);
    }

    let mut results = Vec::with_capacity(req.items.len());
    for item in &req.items {
        let outcome = if item.user_id.is_nil() {
            Err(DirectoryError::InvalidRequest("user_id must be a UUID"))
        } else {
            match checked_role_names(&item.add).and_then(|()| checked_role_names(&item.remove)) {
                Ok(()) => {
                    apply_global_roles(
                        &state,
                        &client,
                        &headers,
                        item.user_id,
                        &item.add,
                        &item.remove,
                    )
                    .await
                }
                Err(e) => Err(e),
            }
        };
        results.push(match outcome {
            Ok((roles, version)) => json!({
                "user_id": item.user_id,
                "status": "ok",
                "roles": roles,
                "authz_version": version,
            }),
            Err(DirectoryError::NotFound(..)) => {
                json!({"user_id": item.user_id, "status": "user_not_found"})
            }
            Err(DirectoryError::Internal) => {
                json!({"user_id": item.user_id, "status": "internal_error"})
            }
            // Invalid names, an unknown role, a role both added and removed.
            Err(_) => json!({"user_id": item.user_id, "status": "invalid_request"}),
        });
    }
    tracing::info!(client_id = %client.0, items = results.len(), "Bulk global roles applied by a machine client");
    Ok(Json(json!({"results": results})).into_response())
}

/// One user's memberships as `GET /internal/users/:id/memberships` answers them, or `None` when
/// there is no such user.
async fn memberships_of(
    state: &AppState,
    user_id: Uuid,
) -> Result<Option<(Vec<Value>, Vec<String>)>, DirectoryError> {
    if state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(|e| storage_error("read user", e))?
        .is_none()
    {
        return Ok(None);
    }
    let orgs = state
        .storage
        .directory()
        .memberships(user_id)
        .await
        .map_err(|e| storage_error("read memberships", e))?;
    let global_roles = state
        .storage
        .authz_outbox()
        .global_role_names(user_id)
        .await
        .map_err(|e| storage_error("read platform roles", e))?;
    let orgs = orgs
        .iter()
        .map(|m| {
            json!({
                "id": m.organization_id,
                "kind": m.kind,
                "role": m.role,
                "status": m.status,
                "template_roles": m.template_roles,
            })
        })
        .collect();
    Ok(Some((orgs, global_roles)))
}

/// GET /internal/users/:id/memberships
pub async fn get_memberships(
    State(state): State<AppState>,
    Extension(client): Extension<ServiceClient>,
    Path(user_id): Path<String>,
) -> Result<Json<Value>, DirectoryError> {
    let user_id = parse_id(&user_id, "user_id must be a UUID")?;
    let Some((orgs, global_roles)) = memberships_of(&state, user_id).await? else {
        return Err(DirectoryError::NotFound(
            "user_not_found",
            "No such identity",
        ));
    };
    tracing::info!(client_id = %client.0, user_id = %user_id, "Memberships read by a machine client");
    Ok(Json(json!({"orgs": orgs, "global_roles": global_roles})))
}

/// POST /internal/users/memberships/bulk
///
/// The single read for each id, in request order. An unknown (or nil) id is `found: false` with
/// no roles and no orgs; a storage failure refuses the whole read (500), which changes nothing.
pub async fn bulk_memberships(
    State(state): State<AppState>,
    Extension(client): Extension<ServiceClient>,
    body: Result<Json<BulkMembershipsRequest>, JsonRejection>,
) -> Result<Response, DirectoryError> {
    let Json(req) = body.map_err(|_| DirectoryError::InvalidRequest("invalid body"))?;
    if req.user_ids.is_empty() || req.user_ids.len() > MAX_BULK_ITEMS {
        return Err(DirectoryError::InvalidRequest(
            "user_ids must hold 1 to 500",
        ));
    }
    if let Err(refused) = spend_items(&state, &client, req.user_ids.len()).await {
        return Ok(refused);
    }
    let mut users = Vec::with_capacity(req.user_ids.len());
    for user_id in &req.user_ids {
        let found = if user_id.is_nil() {
            None
        } else {
            memberships_of(&state, *user_id).await?
        };
        users.push(match found {
            Some((orgs, global_roles)) => json!({
                "user_id": user_id,
                "found": true,
                "global_roles": global_roles,
                "orgs": orgs,
            }),
            None => json!({
                "user_id": user_id,
                "found": false,
                "global_roles": [],
                "orgs": [],
            }),
        });
    }
    tracing::info!(client_id = %client.0, users = users.len(), "Bulk memberships read by a machine client");
    Ok(Json(json!({"users": users})).into_response())
}

#[cfg(test)]
mod tests {
    //! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`.

    use axum::{
        body::Body,
        http::{header, Method, Request, StatusCode},
        Router,
    };
    use lullaby_common::UserRole;
    use serde_json::{json, Value};
    use uuid::Uuid;

    use crate::handlers::sign_in_experience::tests::user_with_token;
    use crate::middleware::{
        SCOPE_DIRECTORY_READ, SCOPE_DIRECTORY_WRITE, SCOPE_GLOBAL_ROLES_WRITE,
    };
    use crate::test_http::own_ip;
    use crate::test_http::TEST_MACHINE_CLIENT;
    use crate::test_support::{app_for, send, test_database_url, test_state, TestResponse};
    use crate::AppState;

    /// The secret every suite seeds the shared machine client fixture with: the client row is
    /// shared, and the suites run at once.
    const SECRET: &str = crate::test_http::TEST_MACHINE_SECRET;

    async fn call(
        app: &Router,
        method: Method,
        uri: &str,
        token: &str,
        body: Option<&Value>,
    ) -> TestResponse {
        call_from(app, &own_ip(), method, uri, token, body).await
    }

    /// `call` from one fixed address, for the tests that count requests per address.
    async fn call_from(
        app: &Router,
        ip: &str,
        method: Method,
        uri: &str,
        token: &str,
        body: Option<&Value>,
    ) -> TestResponse {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("x-real-ip", ip);
        let req = match body {
            Some(b) => req
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(b.to_string())),
            None => req.body(Body::empty()),
        };
        send(app, req.expect("valid request")).await
    }

    /// The machine client fixture with the test secret, and a service token for `scope`.
    async fn machine_token(state: &AppState, app: &Router, scope: &str) -> String {
        let client = crate::test_http::machine_client();
        state.storage.clients().upsert(&client).await.unwrap();
        state.jwt_service.add_expected_audience(&client.id);
        let body = format!(
            "grant_type=client_credentials&client_id={TEST_MACHINE_CLIENT}&client_secret={SECRET}&scope={}",
            scope.replace(':', "%3A")
        );
        let req = Request::builder()
            .method(Method::POST)
            .uri("/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("x-real-ip", own_ip())
            .body(Body::from(body))
            .unwrap();
        let res = send(app, req).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        res.json()["access_token"].as_str().unwrap().to_string()
    }

    fn slug() -> String {
        format!("dir-{}", Uuid::new_v4().simple())
    }

    /// A global role of the test's own (a `roles` row with no organization type), named
    /// `<prefix>_<random letters>` so names sort by prefix.
    async fn global_role(prefix: &str) -> String {
        let letters: String = Uuid::new_v4()
            .simple()
            .to_string()
            .bytes()
            .map(|b| match b {
                b'0'..=b'9' => char::from(b'g' + (b - b'0')),
                other => char::from(other),
            })
            .collect();
        let name = format!("{prefix}_{letters}");
        let url = test_database_url().expect("DB-backed");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&url)
            .await
            .unwrap();
        // These rows are never deleted by the tests that make them; drop the ones an earlier run left behind
        // (older than ten minutes), or the shared database reaches the catalog's cap of global roles.
        sqlx::query(
            "DELETE FROM roles WHERE org_type IS NULL AND description = 'Test global role' \
             AND name ~ '^[a-z]_[a-p]{32}$' AND created_at < now() - interval '10 minutes'",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO roles (name, display_name, description, org_type, is_default, is_system) \
             VALUES ($1, $1, 'Test global role', NULL, FALSE, FALSE)",
        )
        .bind(&name)
        .execute(&pool)
        .await
        .unwrap();
        name
    }

    /// A template role of the test's own (`roles.org_type = 'organization'`, no scopes), for a
    /// test that needs more roles than owner, admin and member. [`drop_template_roles`] removes
    /// it.
    async fn template_role(prefix: &str) -> String {
        let name = format!("{prefix}_{}", Uuid::new_v4().simple());
        let pool = test_pool().await;
        sqlx::query(
            "INSERT INTO roles (name, display_name, description, org_type, is_default, is_system) \
             VALUES ($1, $1, 'Test template role', 'organization', FALSE, FALSE)",
        )
        .bind(&name)
        .execute(&pool)
        .await
        .unwrap();
        name
    }

    async fn drop_template_roles(names: &[String]) {
        // The organizations that used them are deleted first, and their seats with them.
        let pool = test_pool().await;
        let _ = sqlx::query("DELETE FROM roles WHERE org_type = 'organization' AND name = ANY($1)")
            .bind(names)
            .execute(&pool)
            .await;
    }

    async fn test_pool() -> sqlx::PgPool {
        let url = test_database_url().expect("DB-backed");
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&url)
            .await
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn create_organization_is_idempotent_by_id_and_slug_and_refuses_another_name() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let token = machine_token(&state, &app, SCOPE_DIRECTORY_WRITE).await;
        let id = Uuid::new_v4();
        let s = slug();
        let body = json!({"id": id, "name": "Sunrise Ltd", "slug": s, "kind": "organization"});

        let res = call(
            &app,
            Method::POST,
            "/internal/organizations",
            &token,
            Some(&body),
        )
        .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        assert_eq!(res.json()["id"], json!(id));
        let org = state
            .storage
            .organizations()
            .get_organization(id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(org.owner_id, Uuid::nil());
        assert_eq!(org.kind.as_str(), "organization");

        let res = call(
            &app,
            Method::POST,
            "/internal/organizations",
            &token,
            Some(&body),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(res.json()["id"], json!(id));

        let renamed = json!({"id": id, "name": "Other Ltd", "slug": s, "kind": "organization"});
        let res = call(
            &app,
            Method::POST,
            "/internal/organizations",
            &token,
            Some(&renamed),
        )
        .await;
        assert_eq!(res.status, StatusCode::CONFLICT);
        assert_eq!(res.json()["error"], "organization_conflict");

        // No id: the slug finds it.
        let by_slug = json!({"name": "Sunrise Ltd", "slug": s, "kind": "organization"});
        let res = call(
            &app,
            Method::POST,
            "/internal/organizations",
            &token,
            Some(&by_slug),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(res.json()["id"], json!(id));
        let clash = json!({"name": "Someone Else", "slug": s, "kind": "organization"});
        let res = call(
            &app,
            Method::POST,
            "/internal/organizations",
            &token,
            Some(&clash),
        )
        .await;
        assert_eq!(res.status, StatusCode::CONFLICT);
        assert_eq!(res.json()["error"], "slug_already_taken");
        // A new id with a slug that belongs to another organization.
        let taken =
            json!({"id": Uuid::new_v4(), "name": "Sunrise Ltd", "slug": s, "kind": "organization"});
        let res = call(
            &app,
            Method::POST,
            "/internal/organizations",
            &token,
            Some(&taken),
        )
        .await;
        assert_eq!(res.status, StatusCode::CONFLICT);
        assert_eq!(res.json()["error"], "slug_already_taken");

        for bad in [
            json!({"name": "X", "slug": "Has Space", "kind": "organization"}),
            json!({"name": " ", "slug": slug(), "kind": "organization"}),
            json!({"name": "X", "slug": slug(), "kind": "warehouse"}),
            json!({"name": "X", "slug": slug(), "kind": "organization", "owner": "me"}),
        ] {
            let res = call(
                &app,
                Method::POST,
                "/internal/organizations",
                &token,
                Some(&bad),
            )
            .await;
            assert_eq!(res.status, StatusCode::BAD_REQUEST, "{bad}");
            assert_eq!(res.json()["error"], "invalid_request");
        }
        let _ = state.storage.organizations().delete_organization(id).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_department_is_created_under_its_organization_once() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let token = machine_token(&state, &app, SCOPE_DIRECTORY_WRITE).await;
        let post = |body: Value| {
            let (app, token) = (app.clone(), token.clone());
            async move {
                call(
                    &app,
                    Method::POST,
                    "/internal/organizations",
                    &token,
                    Some(&body),
                )
                .await
            }
        };
        let parent = Uuid::new_v4();
        let res = post(
            json!({"id": parent, "name": "Apex Group", "slug": slug(), "kind": "organization"}),
        )
        .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());

        let child = Uuid::new_v4();
        let s = slug();
        let body = json!({"id": child, "name": "Apex HQ", "slug": s, "kind": "department", "parent_id": parent});
        let res = post(body.clone()).await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let stored = state
            .storage
            .organizations()
            .get_organization(child)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.parent_id, Some(parent));
        assert!(
            stored.path.ends_with(&format!("{parent}/")),
            "{}",
            stored.path
        );

        // A repeat is the same organization; the same id with no parent, or another, is not.
        let res = post(body).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let res =
            post(json!({"id": child, "name": "Apex HQ", "slug": s, "kind": "organization"})).await;
        assert_eq!(res.status, StatusCode::CONFLICT);
        assert_eq!(res.json()["error"], "organization_conflict");

        let res = post(json!({"id": Uuid::new_v4(), "name": "X", "slug": slug(), "kind": "organization", "parent_id": Uuid::new_v4()})).await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);
        assert_eq!(res.json()["error"], "parent_not_found");
        for bad in [
            json!({"name": "X", "slug": slug(), "kind": "bank"}),
            json!({"id": parent, "name": "X", "slug": slug(), "kind": "department", "parent_id": parent}),
            json!({"name": "X", "slug": slug(), "kind": "department", "parent_id": Uuid::nil()}),
        ] {
            let res = post(bad.clone()).await;
            assert_eq!(res.status, StatusCode::BAD_REQUEST, "{bad}");
        }

        // An organization takes an admin seat.
        let (user, _) = user_with_token(&state, UserRole::User).await;
        let res = call(
            &app,
            Method::PUT,
            &format!("/internal/organizations/{parent}/members/{}", user.id),
            &token,
            Some(&json!({"role": "admin", "template_roles": []})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let res = call(
            &app,
            Method::DELETE,
            &format!("/internal/organizations/{parent}/members/{}", user.id),
            &token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::NO_CONTENT);

        let orgs = state.storage.organizations();
        let _ = orgs.delete_organization(child).await;
        let _ = orgs.delete_organization(parent).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_seat_is_set_whole_queued_once_and_removed_and_repeats_change_nothing() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let token = machine_token(&state, &app, SCOPE_DIRECTORY_WRITE).await;
        let org_id = Uuid::new_v4();
        let body =
            json!({"id": org_id, "name": "Seat Org", "slug": slug(), "kind": "organization"});
        let res = call(
            &app,
            Method::POST,
            "/internal/organizations",
            &token,
            Some(&body),
        )
        .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let (user, _) = user_with_token(&state, UserRole::User).await;
        let uri = format!("/internal/organizations/{org_id}/members/{}", user.id);
        let outbox = state.storage.authz_outbox();

        let plain = json!({"role": "member", "template_roles": ["member"]});
        let res = call(&app, Method::PUT, &uri, &token, Some(&plain)).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let v1 = res.json()["authz_version"].as_i64().unwrap();
        assert!(v1 > 0, "the seat change bumps authz_version");
        let rows = outbox.rows_for_user(user.id).await.unwrap();
        assert!(
            rows.iter()
                .any(|(_, kind, status)| kind == "membership" && status == "pending"),
            "a pending seat row: {rows:?}"
        );
        let member = state
            .storage
            .organizations()
            .get_member(org_id, user.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(member.roles, vec!["member".to_string()]);

        // The same seat again: no bump, no new row.
        let res = call(&app, Method::PUT, &uri, &token, Some(&plain)).await;
        assert_eq!(res.status, StatusCode::OK);
        assert_eq!(res.json()["authz_version"].as_i64().unwrap(), v1);
        assert_eq!(
            outbox.rows_for_user(user.id).await.unwrap().len(),
            rows.len()
        );

        // Owner and member, then the memberships read.
        let owner = json!({"role": "owner", "template_roles": ["member"]});
        let res = call(&app, Method::PUT, &uri, &token, Some(&owner)).await;
        assert_eq!(res.status, StatusCode::OK);
        assert!(res.json()["authz_version"].as_i64().unwrap() > v1);
        let res = call(
            &app,
            Method::GET,
            &format!("/internal/users/{}/memberships", user.id),
            &token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let orgs = res.json()["orgs"].clone();
        let seat = orgs
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["id"] == json!(org_id))
            .unwrap()
            .clone();
        assert_eq!(seat["role"], "owner");
        assert_eq!(seat["status"], "active");
        assert_eq!(seat["template_roles"], json!(["member"]));
        assert_eq!(seat["kind"], "organization");

        // Back to a plain member: the legacy columns as add_member leaves them.
        let plain = json!({"role": "member"});
        let res = call(&app, Method::PUT, &uri, &token, Some(&plain)).await;
        assert_eq!(res.status, StatusCode::OK);
        let member = state
            .storage
            .organizations()
            .get_member(org_id, user.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(member.role, lullaby_common::MemberRole::Member);
        assert_eq!(member.roles, vec!["member".to_string()]);

        for (bad, code) in [
            (
                json!({"role": "member", "template_roles": ["surgeon"]}),
                "unknown_role",
            ),
            (
                json!({"role": "member", "template_roles": ["owner"]}),
                "unknown_role",
            ),
            (json!({"role": "boss"}), "invalid_request"),
        ] {
            let res = call(&app, Method::PUT, &uri, &token, Some(&bad)).await;
            assert_eq!(res.status, StatusCode::BAD_REQUEST, "{bad}");
            assert_eq!(res.json()["error"], code, "{bad}");
        }
        let res = call(
            &app,
            Method::PUT,
            &format!(
                "/internal/organizations/{}/members/{}",
                Uuid::new_v4(),
                user.id
            ),
            &token,
            Some(&plain),
        )
        .await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);
        assert_eq!(res.json()["error"], "organization_not_found");
        let res = call(
            &app,
            Method::PUT,
            &format!(
                "/internal/organizations/{org_id}/members/{}",
                Uuid::new_v4()
            ),
            &token,
            Some(&plain),
        )
        .await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);
        assert_eq!(res.json()["error"], "user_not_found");

        let res = call(&app, Method::DELETE, &uri, &token, None).await;
        assert_eq!(res.status, StatusCode::NO_CONTENT);
        assert!(state
            .storage
            .organizations()
            .get_member(org_id, user.id)
            .await
            .unwrap()
            .is_none());
        let res = call(&app, Method::DELETE, &uri, &token, None).await;
        assert_eq!(
            res.status,
            StatusCode::NO_CONTENT,
            "removing an absent seat is a no-op"
        );

        let _ = state
            .storage
            .organizations()
            .delete_organization(org_id)
            .await;
        let _ = state.storage.users().delete(user.id).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn any_global_role_is_granted_by_name_and_each_scope_opens_only_its_routes() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (ra, rb) = (global_role("a").await, global_role("b").await);
        let roles_token = machine_token(&state, &app, SCOPE_GLOBAL_ROLES_WRITE).await;
        let directory_token = machine_token(&state, &app, SCOPE_DIRECTORY_WRITE).await;
        let read_token = machine_token(&state, &app, SCOPE_DIRECTORY_READ).await;
        let (user, user_token) = user_with_token(&state, UserRole::User).await;
        let uri = format!("/internal/users/{}/global-roles", user.id);

        let res = call(
            &app,
            Method::PUT,
            &uri,
            &roles_token,
            Some(&json!({"add": [rb, ra]})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body = res.json();
        assert_eq!(body["roles"], json!([ra, rb]));
        let v = body["authz_version"].as_i64().unwrap();
        assert!(v > 0);
        let res = call(
            &app,
            Method::PUT,
            &uri,
            &roles_token,
            Some(&json!({"add": [rb]})),
        )
        .await;
        assert_eq!(
            res.json()["authz_version"].as_i64().unwrap(),
            v,
            "a repeat changes nothing"
        );
        let res = call(
            &app,
            Method::PUT,
            &uri,
            &roles_token,
            Some(&json!({"remove": [ra]})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK);
        assert_eq!(res.json()["roles"], json!([rb]));

        // A name that is no global role is refused, and nothing changes.
        let res = call(
            &app,
            Method::PUT,
            &uri,
            &roles_token,
            Some(&json!({"add": ["no_such_global_role"]})),
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
        assert_eq!(res.json()["error"], "unknown_role");
        let res = call(
            &app,
            Method::PUT,
            &uri,
            &roles_token,
            Some(&json!({"add": [rb], "remove": [rb]})),
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);
        let res = call(
            &app,
            Method::PUT,
            &format!("/internal/users/{}/global-roles", Uuid::new_v4()),
            &roles_token,
            Some(&json!({"add": [rb]})),
        )
        .await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);
        assert_eq!(
            state
                .storage
                .rbac()
                .get_global_roles(user.id)
                .await
                .unwrap(),
            vec![rb.clone()]
        );

        // Each scope opens only its own routes; a person's token opens none.
        let denied = |status: StatusCode| {
            status == StatusCode::FORBIDDEN || status == StatusCode::UNAUTHORIZED
        };
        for token in [&directory_token, &read_token, &user_token] {
            let res = call(&app, Method::PUT, &uri, token, Some(&json!({"add": [ra]}))).await;
            assert!(denied(res.status), "{}", res.status);
        }
        let org = json!({"name": "Nope", "slug": slug(), "kind": "organization"});
        for token in [&roles_token, &read_token, &user_token] {
            let res = call(
                &app,
                Method::POST,
                "/internal/organizations",
                token,
                Some(&org),
            )
            .await;
            assert!(denied(res.status), "{}", res.status);
        }
        // `directory:read` reads memberships, as `directory:write` does; the roles scope does not.
        let memberships = format!("/internal/users/{}/memberships", user.id);
        for token in [&read_token, &directory_token] {
            let res = call(&app, Method::GET, &memberships, token, None).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            assert_eq!(res.json()["global_roles"], json!([rb]));
        }
        let res = call(&app, Method::GET, &memberships, &roles_token, None).await;
        assert!(denied(res.status), "{}", res.status);

        let _ = state.storage.users().delete(user.id).await;
    }
    /// While the organization's SCIM directory decides who is a member (and the owners are the
    /// people it cannot touch), a machine client may not make a co-owner:
    /// `409 directory_authoritative_owner`.
    /// Before, the route wrote a manual `owner` row without the guard the console routes have.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_seat_write_cannot_make_an_owner_while_the_directory_is_authoritative() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let token = machine_token(&state, &app, SCOPE_DIRECTORY_WRITE).await;
        let org_id = Uuid::new_v4();
        let body =
            json!({"id": org_id, "name": "Owner Org", "slug": slug(), "kind": "organization"});
        let res = call(
            &app,
            Method::POST,
            "/internal/organizations",
            &token,
            Some(&body),
        )
        .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let (user, _) = user_with_token(&state, UserRole::User).await;
        let uri = format!("/internal/organizations/{org_id}/members/{}", user.id);
        let owner = json!({"role": "owner", "template_roles": []});

        // The directory only observes: an owner seat is written as before.
        let mut tx = state.storage.begin().await.unwrap();
        let dir = state
            .storage
            .scim()
            .create_directory_in(&mut tx, org_id, None)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let res = call(&app, Method::PUT, &uri, &token, Some(&owner)).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let member = json!({"role": "member", "template_roles": []});
        assert_eq!(
            call(&app, Method::PUT, &uri, &token, Some(&member))
                .await
                .status,
            StatusCode::OK
        );

        let mut tx = state.storage.begin().await.unwrap();
        state
            .storage
            .scim()
            .set_state_in(
                &mut tx,
                dir.id,
                lullaby_storage::scim::DirectoryState::Authoritative,
                None,
                user.id,
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let res = call(&app, Method::PUT, &uri, &token, Some(&owner)).await;
        assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
        assert_eq!(res.json()["error"], "directory_authoritative_owner");
        let roles = state
            .storage
            .organizations()
            .list_member_roles(org_id, user.id)
            .await
            .unwrap();
        assert!(
            roles.iter().all(|r| r.name != "owner"),
            "nothing was written"
        );
        // An admin or a member seat is still written.
        let admin = json!({"role": "admin", "template_roles": []});
        assert_eq!(
            call(&app, Method::PUT, &uri, &token, Some(&admin))
                .await
                .status,
            StatusCode::OK
        );
        let _ = state
            .storage
            .organizations()
            .delete_organization(org_id)
            .await;
        let _ = state.storage.users().delete(user.id).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_seat_writes_leave_one_callers_whole_role_set() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let mut org = lullaby_common::Organization::new("Race Org".into(), slug(), Uuid::nil());
        org.kind = lullaby_common::OrganizationKind::Organization;
        state
            .storage
            .organizations()
            .create_organization(&org)
            .await
            .unwrap();
        let (user, _) = user_with_token(&state, UserRole::User).await;
        let (a, b, c) = (
            template_role("race").await,
            template_role("race").await,
            template_role("race").await,
        );
        let sets: [&[&str]; 2] = [&["member", &a], &[&b, &c]];
        for _ in 0..8 {
            let writes = sets.iter().map(|set| {
                let dir = state.storage.directory();
                let names: Vec<String> = set.iter().map(|s| s.to_string()).collect();
                let (org_id, user_id) = (org.id, user.id);
                tokio::spawn(async move {
                    dir.put_seat(org_id, user_id, lullaby_common::MemberRole::Member, &names)
                        .await
                        .unwrap()
                })
            });
            for w in writes.collect::<Vec<_>>() {
                w.await.unwrap();
            }
            let mut got: Vec<String> = state
                .storage
                .organizations()
                .list_member_roles(org.id, user.id)
                .await
                .unwrap()
                .into_iter()
                .map(|r| r.name)
                .collect();
            got.sort();
            let whole = sets.iter().any(|set| {
                let mut want: Vec<String> = set.iter().map(|s| s.to_string()).collect();
                want.sort();
                want == got
            });
            assert!(whole, "a mixed role set: {got:?}");
        }
        let _ = state
            .storage
            .organizations()
            .delete_organization(org.id)
            .await;
        let _ = state.storage.users().delete(user.id).await;
        drop_template_roles(&[a, b, c]).await;
    }

    // ---- bulk routes (W6.2b copy) ----

    const BULK_ROLES: &str = "/internal/users/global-roles/bulk";
    const BULK_MEMBERSHIPS: &str = "/internal/users/memberships/bulk";

    async fn audit_count(state: &AppState, user_id: Uuid) -> usize {
        let filter = lullaby_storage::audit::AuditEventFilter {
            key_prefix: Some("User.Role.Updated".to_string()),
            target_id: Some(user_id.to_string()),
            limit: 50,
            ..Default::default()
        };
        state
            .storage
            .audit()
            .list_events(&filter)
            .await
            .unwrap()
            .events
            .len()
    }

    async fn version(state: &AppState, user_id: Uuid) -> i64 {
        state
            .storage
            .authz_outbox()
            .authz_version(user_id)
            .await
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_bulk_grant_is_each_items_single_call_and_a_repeat_writes_nothing() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (ra, rb) = (global_role("a").await, global_role("b").await);
        let token = machine_token(&state, &app, SCOPE_GLOBAL_ROLES_WRITE).await;
        let (a, _) = user_with_token(&state, UserRole::User).await;
        let (b, _) = user_with_token(&state, UserRole::User).await;
        let (c, _) = user_with_token(&state, UserRole::User).await;
        let unknown = Uuid::new_v4();
        let (va, vb) = (version(&state, a.id).await, version(&state, b.id).await);
        let outbox = state.storage.authz_outbox();
        let rows_before = outbox.rows_for_user(a.id).await.unwrap().len();

        let body = json!({"items": [
            {"user_id": a.id, "add": [rb]},
            {"user_id": unknown, "add": [rb]},
            {"user_id": b.id, "add": [rb, ra]},
            // Added and removed at once: refused like the single route, the others unaffected.
            {"user_id": c.id, "add": [rb], "remove": [rb]},
        ]});
        let res = call(&app, Method::POST, BULK_ROLES, &token, Some(&body)).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let results = res.json()["results"].clone();
        let results = results.as_array().unwrap();
        assert_eq!(results.len(), 4);
        assert_eq!(results[0]["user_id"], json!(a.id));
        assert_eq!(results[0]["status"], "ok");
        assert_eq!(results[0]["roles"], json!([rb]));
        assert!(results[0]["authz_version"].as_i64().unwrap() > va);
        assert_eq!(results[1]["user_id"], json!(unknown));
        assert_eq!(results[1]["status"], "user_not_found");
        assert!(results[1].get("roles").is_none());
        assert_eq!(results[2]["status"], "ok");
        assert_eq!(results[2]["roles"], json!([ra, rb]));
        assert!(results[2]["authz_version"].as_i64().unwrap() > vb);
        assert_eq!(results[3]["status"], "invalid_request");

        for (user, roles) in [
            (a.id, vec![rb.as_str()]),
            (b.id, vec![ra.as_str(), rb.as_str()]),
            (c.id, vec![]),
        ] {
            let mut held = state.storage.rbac().get_global_roles(user).await.unwrap();
            held.sort();
            let want: Vec<String> = roles.iter().map(|r| r.to_string()).collect();
            assert_eq!(held, want);
        }
        assert_eq!(audit_count(&state, a.id).await, 1);
        assert_eq!(audit_count(&state, b.id).await, 1);
        assert_eq!(audit_count(&state, c.id).await, 0);
        assert_eq!(audit_count(&state, unknown).await, 0);
        let rows_a = outbox.rows_for_user(a.id).await.unwrap();
        assert!(rows_a.len() > rows_before, "an outbox row for the grant");
        assert!(rows_a.iter().any(|(_, _, status)| status == "pending"));
        let rows_b = outbox.rows_for_user(b.id).await.unwrap();
        assert!(!rows_b.is_empty());
        assert!(outbox.rows_for_user(c.id).await.unwrap().is_empty());

        // The single route for the same call answers the same roles and version.
        let single = call(
            &app,
            Method::PUT,
            &format!("/internal/users/{}/global-roles", a.id),
            &token,
            Some(&json!({"add": [rb]})),
        )
        .await;
        assert_eq!(single.json()["roles"], results[0]["roles"]);
        assert_eq!(single.json()["authz_version"], results[0]["authz_version"]);

        // The same request again: nothing is written, nothing audited, no version moves.
        let (count_a, count_b) = (rows_a.len(), rows_b.len());
        let (va2, vb2) = (version(&state, a.id).await, version(&state, b.id).await);
        let valid = json!({"items": [
            {"user_id": a.id, "add": [rb]},
            {"user_id": b.id, "add": [rb, ra]},
        ]});
        let res = call(&app, Method::POST, BULK_ROLES, &token, Some(&valid)).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let again = res.json()["results"].clone();
        assert_eq!(again[0]["status"], "ok");
        assert_eq!(again[0]["authz_version"], json!(va2));
        assert_eq!(again[1]["authz_version"], json!(vb2));
        assert_eq!(version(&state, a.id).await, va2);
        assert_eq!(version(&state, b.id).await, vb2);
        assert_eq!(audit_count(&state, a.id).await, 1);
        assert_eq!(audit_count(&state, b.id).await, 1);
        assert_eq!(outbox.rows_for_user(a.id).await.unwrap().len(), count_a);
        assert_eq!(outbox.rows_for_user(b.id).await.unwrap().len(), count_b);

        // Revoking through the bulk route works the same way.
        let res = call(
            &app,
            Method::POST,
            BULK_ROLES,
            &token,
            Some(&json!({"items": [{"user_id": b.id, "remove": [ra]}]})),
        )
        .await;
        assert_eq!(res.json()["results"][0]["roles"], json!([rb]));

        for id in [a.id, b.id, c.id] {
            let _ = state.storage.users().delete(id).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_bad_role_fails_only_its_item_and_each_bulk_route_needs_its_scope() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let ra = global_role("a").await;
        let token = machine_token(&state, &app, SCOPE_GLOBAL_ROLES_WRITE).await;
        let (a, _) = user_with_token(&state, UserRole::User).await;
        let (b, _) = user_with_token(&state, UserRole::User).await;
        let (c, _) = user_with_token(&state, UserRole::User).await;

        let body = json!({"items": [
            {"user_id": a.id, "add": [ra]},
            {"user_id": b.id, "add": ["no_such_global_role"]},
            {"user_id": c.id, "add": ["Not A Role"]},
        ]});
        let res = call(&app, Method::POST, BULK_ROLES, &token, Some(&body)).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let results = res.json()["results"].clone();
        assert_eq!(results[0]["status"], "ok");
        assert_eq!(results[0]["roles"], json!([ra]));
        assert_eq!(results[1]["status"], "invalid_request");
        assert_eq!(results[2]["status"], "invalid_request");
        for user in [b.id, c.id] {
            assert!(state
                .storage
                .rbac()
                .get_global_roles(user)
                .await
                .unwrap()
                .is_empty());
            assert_eq!(audit_count(&state, user).await, 0);
            assert_eq!(version(&state, user).await, 0);
        }

        // The directory scopes and a person's token do not open the roles route.
        let directory = machine_token(&state, &app, SCOPE_DIRECTORY_WRITE).await;
        let read = machine_token(&state, &app, SCOPE_DIRECTORY_READ).await;
        let (_, user_token) = user_with_token(&state, UserRole::User).await;
        let one = json!({"items": [{"user_id": b.id, "add": [ra]}]});
        for t in [&directory, &read, &user_token] {
            let res = call(&app, Method::POST, BULK_ROLES, t, Some(&one)).await;
            assert!(
                res.status == StatusCode::FORBIDDEN || res.status == StatusCode::UNAUTHORIZED,
                "{}",
                res.status
            );
        }
        // The roles scope and a person's token do not open the memberships read; either
        // directory scope does.
        let ids = json!({"user_ids": [a.id]});
        for t in [&token, &user_token] {
            let res = call(&app, Method::POST, BULK_MEMBERSHIPS, t, Some(&ids)).await;
            assert!(
                res.status == StatusCode::FORBIDDEN || res.status == StatusCode::UNAUTHORIZED,
                "{}",
                res.status
            );
        }
        for t in [&read, &directory] {
            let res = call(&app, Method::POST, BULK_MEMBERSHIPS, t, Some(&ids)).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            assert_eq!(res.json()["users"][0]["global_roles"], json!([ra]));
        }

        for id in [a.id, b.id, c.id] {
            let _ = state.storage.users().delete(id).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_bulk_request_must_hold_1_to_500_unique_items_and_500_are_accepted() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let token = machine_token(&state, &app, SCOPE_GLOBAL_ROLES_WRITE).await;
        let dup = Uuid::new_v4();
        let item = |id: Uuid| json!({"user_id": id, "add": ["any_role"]});

        let bad = [
            json!({"items": []}),
            json!({"items": [item(dup), item(dup)]}),
            json!({"items": (0..501).map(|_| item(Uuid::new_v4())).collect::<Vec<_>>()}),
            json!({"items": [{"user_id": "not-a-uuid", "add": ["any_role"]}]}),
            json!({"items": [{"user_id": dup, "colour": "red"}]}),
            json!({}),
        ];
        for body in bad {
            let res = call(&app, Method::POST, BULK_ROLES, &token, Some(&body)).await;
            assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
            assert_eq!(res.json()["error"], "invalid_request");
        }
        let res = call(
            &app,
            Method::POST,
            BULK_MEMBERSHIPS,
            &token,
            Some(&json!({"user_ids": []})),
        )
        .await;
        // The roles token does not open the memberships route; a directory one does.
        assert!(res.status == StatusCode::FORBIDDEN || res.status == StatusCode::UNAUTHORIZED);
        let directory = machine_token(&state, &app, SCOPE_DIRECTORY_WRITE).await;
        for body in [
            json!({"user_ids": []}),
            json!({"user_ids": (0..501).map(|_| Uuid::new_v4()).collect::<Vec<_>>()}),
            json!({"user_ids": ["x"]}),
        ] {
            let res = call(
                &app,
                Method::POST,
                BULK_MEMBERSHIPS,
                &directory,
                Some(&body),
            )
            .await;
            assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
        }

        // Exactly 500 pass the body limit and the count; none of them exists.
        let full = json!({"items": (0..500).map(|_| item(Uuid::new_v4())).collect::<Vec<_>>()});
        let res = call(&app, Method::POST, BULK_ROLES, &token, Some(&full)).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let results = res.json()["results"].clone();
        assert_eq!(results.as_array().unwrap().len(), 500);
        assert!(results
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["status"] == "user_not_found"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn bulk_memberships_answer_what_the_single_read_answers() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let directory = machine_token(&state, &app, SCOPE_DIRECTORY_WRITE).await;
        let roles = machine_token(&state, &app, SCOPE_GLOBAL_ROLES_WRITE).await;
        let (ra, rb) = (global_role("a").await, global_role("b").await);
        let org_id = Uuid::new_v4();
        let res = call(
            &app,
            Method::POST,
            "/internal/organizations",
            &directory,
            Some(&json!({"id": org_id, "name": "Bulk Organization", "slug": slug(), "kind": "organization"})),
        )
        .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let (seated, _) = user_with_token(&state, UserRole::User).await;
        let (plain, _) = user_with_token(&state, UserRole::User).await;
        let unknown = Uuid::new_v4();
        let res = call(
            &app,
            Method::PUT,
            &format!("/internal/organizations/{org_id}/members/{}", seated.id),
            &directory,
            Some(&json!({"role": "member", "template_roles": ["member"]})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let res = call(
            &app,
            Method::PUT,
            &format!("/internal/users/{}/global-roles", seated.id),
            &roles,
            Some(&json!({"add": [rb, ra]})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        let res = call(
            &app,
            Method::POST,
            BULK_MEMBERSHIPS,
            &directory,
            Some(&json!({"user_ids": [seated.id, unknown, plain.id, Uuid::nil()]})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let users = res.json()["users"].clone();
        let users = users.as_array().unwrap();
        assert_eq!(users.len(), 4);
        for (i, id) in [seated.id, unknown, plain.id, Uuid::nil()]
            .iter()
            .enumerate()
        {
            assert_eq!(users[i]["user_id"], json!(id), "request order");
        }
        assert_eq!(users[0]["found"], true);
        assert_eq!(users[2]["found"], true);
        for i in [1, 3] {
            assert_eq!(users[i]["found"], false);
            assert_eq!(users[i]["global_roles"], json!([]));
            assert_eq!(users[i]["orgs"], json!([]));
        }
        for (i, id) in [(0, seated.id), (2, plain.id)] {
            let single = call(
                &app,
                Method::GET,
                &format!("/internal/users/{id}/memberships"),
                &directory,
                None,
            )
            .await;
            assert_eq!(single.status, StatusCode::OK);
            assert_eq!(users[i]["global_roles"], single.json()["global_roles"]);
            assert_eq!(users[i]["orgs"], single.json()["orgs"]);
        }
        assert_eq!(users[0]["global_roles"], json!([ra, rb]));
        assert_eq!(users[0]["orgs"][0]["id"], json!(org_id));
        assert_eq!(users[0]["orgs"][0]["template_roles"], json!(["member"]));
        assert_eq!(users[2]["orgs"], json!([]));

        let _ = state
            .storage
            .organizations()
            .delete_organization(org_id)
            .await;
        for id in [seated.id, plain.id] {
            let _ = state.storage.users().delete(id).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_bulk_call_costs_one_request_and_its_items_count_against_the_client_budget() {
        if test_database_url().is_none() {
            return;
        }
        // One request bucket hit per call: two calls a minute, 5 items each.
        let mut state = test_state().await;
        state.admin_rate_limiter =
            std::sync::Arc::new(crate::ratelimit::AdminRateLimiter::new(2, 60));
        let app = app_for(state.clone()).await;
        let ip = own_ip();
        let token = machine_token(&state, &app, SCOPE_GLOBAL_ROLES_WRITE).await;
        let items = |n: usize| {
            json!({"items": (0..n)
                .map(|_| json!({"user_id": Uuid::new_v4(), "add": ["any_role"]}))
                .collect::<Vec<_>>()})
        };
        for _ in 0..2 {
            let res = call_from(&app, &ip, Method::POST, BULK_ROLES, &token, Some(&items(5))).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        }
        let res = call_from(&app, &ip, Method::POST, BULK_ROLES, &token, Some(&items(5))).await;
        assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
        assert!(res.headers.contains_key(header::RETRY_AFTER));

        // The item budget: 10 a minute here. A refused call is not charged.
        let mut state = test_state().await;
        state.directory_items_limiter = std::sync::Arc::new(
            crate::ratelimit::AdminRateLimiter::named("directory_items", 10, 60),
        );
        let app = app_for(state.clone()).await;
        let token = machine_token(&state, &app, SCOPE_GLOBAL_ROLES_WRITE).await;
        let res = call(&app, Method::POST, BULK_ROLES, &token, Some(&items(6))).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let res = call(&app, Method::POST, BULK_ROLES, &token, Some(&items(6))).await;
        assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
        assert!(res.headers.contains_key(header::RETRY_AFTER));
        let res = call(&app, Method::POST, BULK_ROLES, &token, Some(&items(4))).await;
        assert_eq!(res.status, StatusCode::OK, "4 more fit: {}", res.text());
        let res = call(&app, Method::POST, BULK_ROLES, &token, Some(&items(1))).await;
        assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
        // The single route is not charged to the item budget.
        let res = call(
            &app,
            Method::PUT,
            &format!("/internal/users/{}/global-roles", Uuid::new_v4()),
            &token,
            Some(&json!({"add": ["any_role"]})),
        )
        .await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);
        // The memberships read shares the client's item budget.
        let directory = machine_token(&state, &app, SCOPE_DIRECTORY_WRITE).await;
        let res = call(
            &app,
            Method::POST,
            BULK_MEMBERSHIPS,
            &directory,
            Some(&json!({"user_ids": [Uuid::new_v4()]})),
        )
        .await;
        assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
    }
}
