//! The owner's side of SCIM directory sync (enterprise SSO phase E, E2b): create the
//! organization's directory, make and revoke its tokens, read its summary.
//!
//! - `POST /organizations/:org_id/directory`, `POST .../directory/tokens`,
//!   `DELETE .../directory/tokens/:token_id`: an owner (or a platform admin acting by that power),
//!   with an **anchored** `scim_manage` proof spent on the transaction of the change
//!   ([`super::step_up::spend_account_proof_for_org_in`]), so a refused or conflicting change
//!   leaves the proof unspent.
//! - `GET .../directory`: owners, admins and platform admins read the summary.
//!
//! **The management operations are cores that take an [`Actor`]** ([`create_directory`],
//! [`create_token`], [`revoke_token`], [`summary`]): the handlers check the owner and spend the
//! proof, and phase D's setup portal (D8) calls the same cores with `Actor::SetupLink` behind a
//! fresh emailed code. A core writes nothing into a user column but `actor.user_id()`, which is
//! `None` for a link. After the commit the caller calls [`announce`], which records the audit
//! event and raises the owners' alert for either kind of actor.
//!
//! With `SCIM_ENABLED` false every route here answers `409 scim_unavailable`.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use lullaby_core::{Claims, JwtService};
use lullaby_storage::scim::{CreateDirectoryError, CreateTokenError, ScimDirectory, ScimToken};
use lullaby_storage::PgConnection;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::security_alert::{Alert, AlertKind, Scope};
use super::sso_approval::{require_owner, session_of};
use super::sso_draft::Actor;
use crate::error::ApiError;
use crate::AppState;

/// The proof purpose of creating a directory or a token and of revoking a token.
pub(super) const MANAGE_PURPOSE: &str = "scim_manage";

/// Characters a token's label may have at most.
const MAX_LABEL_CHARS: usize = 80;
/// How many request errors the summary lists.
const SUMMARY_ERRORS: i64 = 20;

/// `409 scim_unavailable` while `SCIM_ENABLED` is off: nothing SCIM is reachable.
pub(super) fn require_enabled(state: &AppState) -> Result<(), ApiError> {
    if state.config.security.scim_enabled {
        Ok(())
    } else {
        Err(ApiError::coded(
            StatusCode::CONFLICT,
            "scim_unavailable",
            "Directory sync is not available yet",
        ))
    }
}

pub(super) async fn org_of(
    state: &AppState,
    org_id: Uuid,
) -> Result<lullaby_common::Organization, ApiError> {
    state
        .storage
        .organizations()
        .get_organization(org_id)
        .await?
        .ok_or_else(|| {
            ApiError::coded(
                StatusCode::NOT_FOUND,
                "organization_not_found",
                "Organization not found",
            )
        })
}

pub(super) fn directory_not_found() -> ApiError {
    ApiError::coded(
        StatusCode::NOT_FOUND,
        "directory_not_found",
        "This organization has no directory",
    )
}

// ---- the cores ---------------------------------------------------------------------------

/// What a core did, for [`announce`] to record after the caller's commit.
#[derive(Debug, Clone)]
pub(crate) struct Change {
    kind: AlertKind,
    extra: Value,
}

/// Create the organization's directory in `observing`, on the caller's transaction.
/// `409 directory_exists` when it already has one.
pub(crate) async fn create_directory(
    state: &AppState,
    conn: &mut PgConnection,
    actor: Actor,
    org_id: Uuid,
) -> Result<(ScimDirectory, Change), ApiError> {
    match state
        .storage
        .scim()
        .create_directory_in(conn, org_id, actor.user_id())
        .await
    {
        Ok(directory) => Ok((
            directory,
            Change {
                kind: AlertKind::DirectoryCreated,
                extra: json!({}),
            },
        )),
        Err(CreateDirectoryError::Exists) => Err(ApiError::coded(
            StatusCode::CONFLICT,
            "directory_exists",
            "This organization already has a directory",
        )),
        Err(CreateDirectoryError::OrganizationNotFound) => Err(ApiError::coded(
            StatusCode::NOT_FOUND,
            "organization_not_found",
            "Organization not found",
        )),
        Err(CreateDirectoryError::Storage(e)) => Err(e.into()),
    }
}

/// A token and the secret that is shown once.
pub(crate) struct NewToken {
    pub token: ScimToken,
    /// `lscim_` and 43 base64url characters; only its SHA-256 is stored.
    pub secret: String,
}

/// Validate a label (trimmed, at most 80 characters, no control character); `None` for none.
pub(crate) fn clean_label(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.chars().count() > MAX_LABEL_CHARS || raw.chars().any(char::is_control) {
        return Err(ApiError::coded(
            StatusCode::BAD_REQUEST,
            "invalid_label",
            "A label is at most 80 characters",
        ));
    }
    Ok(Some(raw.to_string()))
}

/// Make a token on the caller's transaction (the directory row is locked, so two concurrent
/// creates cannot pass the cap of two live tokens). `409 token_limit` when it holds two.
pub(crate) async fn create_token(
    state: &AppState,
    conn: &mut PgConnection,
    actor: Actor,
    directory_id: Uuid,
    label: Option<&str>,
) -> Result<(NewToken, Change), ApiError> {
    let secret = super::coded_error::opaque("lscim_");
    let hash = JwtService::hash_refresh_token(&secret);
    let scim = state.storage.scim();
    // A link's token names the link, never a user; a person's names the person.
    let made = match actor {
        Actor::SetupLink(link) => {
            scim.create_link_token_in(conn, directory_id, &hash, label, link)
                .await
        }
        _ => {
            scim.create_token_in(conn, directory_id, &hash, label, actor.user_id())
                .await
        }
    };
    match made {
        Ok(token) => Ok((
            NewToken { token, secret },
            Change {
                kind: AlertKind::DirectoryTokenCreated,
                extra: json!({}),
            },
        )),
        Err(CreateTokenError::TooMany) => Err(ApiError::coded(
            StatusCode::CONFLICT,
            "token_limit",
            "A directory holds two tokens at most. Revoke one first",
        )),
        Err(CreateTokenError::LinkLimit) => Err(ApiError::coded(
            StatusCode::TOO_MANY_REQUESTS,
            "setup_scim_token_limit",
            "This setup link has made all the tokens it can. Ask an owner for a new link",
        )),
        Err(CreateTokenError::NotObserving) => Err(ApiError::coded(
            StatusCode::CONFLICT,
            "directory_not_observing",
            "Directory sync is already switched on for this organization. Ask an owner for a token",
        )),
        Err(CreateTokenError::LinkNotLive) => Err(super::setup_portal::link_unavailable()),
        Err(CreateTokenError::DirectoryNotFound) => Err(directory_not_found()),
        Err(CreateTokenError::Storage(e)) => Err(e.into()),
    }
}

/// Revoke one token of the directory on the caller's transaction. `404` for another directory's
/// token or one already revoked. A setup link revokes only the tokens its own link made; any
/// other token is `404` to it, as if it did not exist.
pub(crate) async fn revoke_token(
    state: &AppState,
    conn: &mut PgConnection,
    actor: Actor,
    directory_id: Uuid,
    token_id: Uuid,
) -> Result<(ScimToken, Change), ApiError> {
    let scim = state.storage.scim();
    let revoked = match actor {
        Actor::SetupLink(link) => {
            scim.revoke_link_token_in(conn, directory_id, token_id, link)
                .await?
        }
        _ => scim.revoke_token_in(conn, directory_id, token_id).await?,
    };
    match revoked {
        Some(token) => Ok((
            token,
            Change {
                kind: AlertKind::DirectoryTokenRevoked,
                extra: json!({}),
            },
        )),
        None => Err(ApiError::coded(
            StatusCode::NOT_FOUND,
            "token_not_found",
            "No such live token for this directory",
        )),
    }
}

/// What the owner's console reads: `{id, base_url, state, seat_rule, counts, tokens, queue,
/// last_errors}`. No secret, no attribute value.
pub(crate) async fn summary(
    state: &AppState,
    directory: &ScimDirectory,
) -> Result<Value, ApiError> {
    let scim = state.storage.scim();
    let counts = scim.user_counts(directory.id).await?;
    let groups = scim.group_count(directory.id).await?;
    let tokens = scim.tokens(directory.id).await?;
    let pending = scim.pending_count(directory.id).await?;
    let failed = scim.failed_count(directory.id).await?;
    let errors = scim
        .last_request_errors(directory.id, SUMMARY_ERRORS)
        .await?;
    Ok(json!({
        "id": directory.id,
        "base_url": crate::scim::discovery::base_url(state, directory.id),
        "state": directory.state,
        "resume_state": directory.resume_state,
        "seat_rule": directory.seat_rule,
        "dry_run_at": directory.dry_run_at,
        "authoritative_at": directory.authoritative_at,
        "created_at": directory.created_at,
        "counts": {
            "users": counts.total,
            "active": counts.active,
            "groups": groups,
            "pending_create": counts.pending_create,
            "created": counts.created,
            "linked": counts.linked,
            "pending_link": counts.pending_link,
            "unlinked": counts.unlinked,
            "conflict": counts.conflict,
        },
        "tokens": tokens
            .iter()
            .map(|t| json!({
                "id": t.id,
                "label": t.label,
                "created_at": t.created_at,
                "last_used_at": t.last_used_at,
                "revoked_at": t.revoked_at,
                "via_setup_link": t.via_setup_link,
            }))
            .collect::<Vec<_>>(),
        "queue": { "pending": pending, "failed": failed },
        "last_errors": errors
            .iter()
            .map(|e| json!({
                "at": e.at,
                "method": e.method,
                "route": e.route,
                "status": e.status,
                "scim_type": e.scim_type,
                "detail": e.detail,
            }))
            .collect::<Vec<_>>(),
    }))
}

/// After the caller's commit: the audit event (with the actor, a person or a setup link) and the
/// owners' alert. Neither can fail the request, the change already happened.
pub(crate) async fn announce(
    state: &AppState,
    headers: &HeaderMap,
    org: &lullaby_common::Organization,
    actor: Actor,
    method: Option<&str>,
    change: Change,
) {
    super::security_alert::raise(
        state,
        headers,
        Alert {
            kind: change.kind,
            scope: Scope::Org(org),
            user_id: actor.user_id(),
            method,
            email: true,
            extra: Some(change.extra),
            actor: Some(actor.audit()),
        },
    )
    .await;
}

// ---- the routes --------------------------------------------------------------------------

/// `POST /organizations/:org_id/directory` -> `201 {id, base_url}`.
///
/// Refusals before the proof is spent: `409 scim_unavailable`, `403 owner_required`, `409
/// directory_exists`.
pub async fn create_directory_route(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    require_enabled(&state)?;
    crate::sso_binding::refuse_current_if_bound()?;
    let org = org_of(&state, org_id).await?;
    let member = require_owner(&state, user_id, &org).await?;
    let session_id = session_of(&claims)?;
    if state
        .storage
        .scim()
        .directory_for_org(org_id)
        .await?
        .is_some()
    {
        return Err(ApiError::coded(
            StatusCode::CONFLICT,
            "directory_exists",
            "This organization already has a directory",
        ));
    }
    let actor = Actor::from(member);
    let mut tx = state.storage.begin().await?;
    let spent = super::step_up::spend_account_proof_for_org_in(
        &state,
        &mut tx,
        &headers,
        user_id,
        session_id,
        MANAGE_PURPOSE,
        org_id,
    )
    .await?;
    // A conflict drops the transaction, which leaves the proof unspent.
    let (directory, change) = create_directory(&state, &mut tx, actor, org_id).await?;
    tx.commit().await.map_err(ApiError::internal_from)?;
    announce(
        &state,
        &headers,
        &org,
        actor,
        spent.method.as_deref(),
        change,
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": directory.id,
            "base_url": crate::scim::discovery::base_url(&state, directory.id),
            "state": directory.state,
        })),
    )
        .into_response())
}

/// `GET /organizations/:org_id/directory` for owners, admins and platform admins.
pub async fn get_directory(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    require_enabled(&state)?;
    super::sso::require_org_admin(&state, user_id, org_id).await?;
    let directory = state
        .storage
        .scim()
        .directory_for_org(org_id)
        .await?
        .ok_or_else(directory_not_found)?;
    Ok(Json(summary(&state, &directory).await?))
}

#[derive(Debug, Default, Deserialize)]
pub struct CreateTokenRequest {
    label: Option<String>,
}

/// `POST /organizations/:org_id/directory/tokens` -> `201 {id, token, label, created_at}`. The
/// token is in this answer and nowhere else; only its SHA-256 is stored.
pub async fn create_token_route(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    body: Option<Json<CreateTokenRequest>>,
) -> Result<Response, ApiError> {
    require_enabled(&state)?;
    crate::sso_binding::refuse_current_if_bound()?;
    let org = org_of(&state, org_id).await?;
    let member = require_owner(&state, user_id, &org).await?;
    let session_id = session_of(&claims)?;
    let label = clean_label(body.as_ref().and_then(|b| b.label.as_deref()))?;
    let directory = state
        .storage
        .scim()
        .directory_for_org(org_id)
        .await?
        .ok_or_else(directory_not_found)?;
    let live = state
        .storage
        .scim()
        .tokens(directory.id)
        .await?
        .iter()
        .filter(|t| t.revoked_at.is_none())
        .count();
    if live as i64 >= lullaby_storage::scim::MAX_LIVE_TOKENS {
        return Err(ApiError::coded(
            StatusCode::CONFLICT,
            "token_limit",
            "A directory holds two tokens at most. Revoke one first",
        ));
    }
    let actor = Actor::from(member);
    let mut tx = state.storage.begin().await?;
    let spent = super::step_up::spend_account_proof_for_org_in(
        &state,
        &mut tx,
        &headers,
        user_id,
        session_id,
        MANAGE_PURPOSE,
        org_id,
    )
    .await?;
    let (made, change) =
        create_token(&state, &mut tx, actor, directory.id, label.as_deref()).await?;
    tx.commit().await.map_err(ApiError::internal_from)?;
    announce(
        &state,
        &headers,
        &org,
        actor,
        spent.method.as_deref(),
        change,
    )
    .await;
    // The security-headers layer marks every answer `no-store`, which a secret needs.
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": made.token.id,
            "token": made.secret,
            "label": made.token.label,
            "created_at": made.token.created_at,
        })),
    )
        .into_response())
}

/// `DELETE /organizations/:org_id/directory/tokens/:token_id` -> `204`.
pub async fn revoke_token_route(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Path((org_id, token_id)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    require_enabled(&state)?;
    crate::sso_binding::refuse_current_if_bound()?;
    let org = org_of(&state, org_id).await?;
    let member = require_owner(&state, user_id, &org).await?;
    let session_id = session_of(&claims)?;
    let directory = state
        .storage
        .scim()
        .directory_for_org(org_id)
        .await?
        .ok_or_else(directory_not_found)?;
    let actor = Actor::from(member);
    let mut tx = state.storage.begin().await?;
    let spent = super::step_up::spend_account_proof_for_org_in(
        &state,
        &mut tx,
        &headers,
        user_id,
        session_id,
        MANAGE_PURPOSE,
        org_id,
    )
    .await?;
    let (_, change) = revoke_token(&state, &mut tx, actor, directory.id, token_id).await?;
    tx.commit().await.map_err(ApiError::internal_from)?;
    announce(
        &state,
        &headers,
        &org,
        actor,
        spent.method.as_deref(),
        change,
    )
    .await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ---- the owner's directory view (E10a) -----------------------------------------------------

use axum::extract::Query;
use lullaby_storage::scim::{UserCond, UserQuery};
use std::collections::HashMap;

/// Rows a page of the view returns at most.
const VIEW_PAGE_MAX: i64 = 100;
const VIEW_PAGE_DEFAULT: i64 = 50;

fn page(params: &HashMap<String, String>) -> (i64, i64) {
    let int = |name: &str| params.get(name).and_then(|v| v.trim().parse::<i64>().ok());
    (
        int("offset").unwrap_or(0).max(0),
        int("limit")
            .unwrap_or(VIEW_PAGE_DEFAULT)
            .clamp(1, VIEW_PAGE_MAX),
    )
}

/// A person's directory row as the owner sees it: masked address and phone, no userName in the
/// clear (it is usually the address), no document, no external id.
fn user_view(user: &lullaby_storage::scim::ScimUser, groups: &[(Uuid, String)]) -> Value {
    let phone = user
        .resource
        .get("phoneNumbers")
        .and_then(Value::as_array)
        .and_then(|list| {
            list.iter()
                .find_map(|p| p.get("value").and_then(Value::as_str))
        })
        .map(super::sso::mask_phone);
    json!({
        "id": user.id,
        "name": user.display_name,
        "email_masked": user.work_email.as_deref().map(super::sso::mask_email),
        "user_name_masked": if user.user_name.contains('@') {
            super::sso::mask_email(&user.user_name)
        } else {
            user.user_name.chars().next().map_or_else(|| "***".to_string(), |c| format!("{c}***"))
        },
        "phone_masked": phone,
        "active": user.active,
        "link_state": user.link_state,
        "linked": user.user_id.is_some(),
        "created_at": user.created_at,
        "deactivated_at": user.deactivated_at,
        "groups": groups.iter().map(|(id, name)| json!({"id": id, "display_name": name})).collect::<Vec<_>>(),
    })
}

/// `GET /organizations/:org_id/directory/users?offset&limit&state&active` (owners, admins and
/// platform admins; a session bound to this organization may read).
pub async fn list_directory_users(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    require_enabled(&state)?;
    super::sso::require_org_admin(&state, user_id, org_id).await?;
    let directory = state
        .storage
        .scim()
        .directory_for_org(org_id)
        .await?
        .ok_or_else(directory_not_found)?;
    let (offset, limit) = page(&params);
    let mut conditions = Vec::new();
    if let Some(s) = params.get("state").filter(|s| !s.is_empty()) {
        conditions.push(UserCond::LinkState(s.clone()));
    }
    match params.get("active").map(String::as_str) {
        Some("true") => conditions.push(UserCond::Active(true)),
        Some("false") => conditions.push(UserCond::Active(false)),
        _ => {}
    }
    let scim = state.storage.scim();
    let (total, rows) = scim
        .list_users(
            directory.id,
            &UserQuery {
                conditions,
                offset,
                limit,
            },
        )
        .await?;
    let ids: Vec<Uuid> = rows.iter().map(|u| u.id).collect();
    let groups = scim.groups_of_users(directory.id, &ids).await?;
    let users: Vec<Value> = rows
        .iter()
        .map(|u| {
            let mine: Vec<(Uuid, String)> = groups
                .iter()
                .filter(|g| g.scim_user_id == u.id)
                .map(|g| (g.group_id, g.display_name.clone()))
                .collect();
            user_view(u, &mine)
        })
        .collect();
    Ok(Json(
        json!({ "total": total, "offset": offset, "limit": limit, "users": users }),
    ))
}

/// `GET /organizations/:org_id/directory/groups?offset&limit`: each group with its member count
/// and the roles it is mapped to.
pub async fn list_directory_groups(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    require_enabled(&state)?;
    super::sso::require_org_admin(&state, user_id, org_id).await?;
    let directory = state
        .storage
        .scim()
        .directory_for_org(org_id)
        .await?
        .ok_or_else(directory_not_found)?;
    let (offset, limit) = page(&params);
    let (total, groups) = state
        .storage
        .scim()
        .group_summaries(org_id, directory.id, offset, limit)
        .await?;
    let groups: Vec<Value> = groups
        .iter()
        .map(|g| {
            json!({
                "id": g.group.id,
                "display_name": g.group.display_name,
                "members": g.members,
                "mappings": g.mappings.iter().map(|m| json!({
                    "id": m.id,
                    "role_id": m.role_id,
                    "role": m.role_name,
                    "grants_admin": m.grants_admin,
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(Json(
        json!({ "total": total, "offset": offset, "limit": limit, "groups": groups }),
    ))
}
