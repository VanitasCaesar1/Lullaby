//! The setup portal's directory-sync step (enterprise SSO phase D, D8): `/setup/scim/*`, intent
//! `scim`.
//!
//! The contact makes the organization's directory (always `observing`), makes tokens for the
//! identity provider, and reads counts and the last twenty request errors. Every write goes
//! through phase E's cores in [`super::scim_admin`] with `Actor::SetupLink`, on a **fresh code**
//! (`SetupContext::fresh`, five minutes) instead of the anchored `scim_manage` proof an owner
//! spends.
//!
//! What a link cannot do is by construction, not by a check here:
//! - the authoritative switch, dry run and group mappings are owner-only handlers that need a
//!   person's owner role, which this file never calls and the portal has no route to (a source
//!   test keeps it so);
//! - a link revokes only the tokens its own link made (storage's `revoke_link_token_in`), and one
//!   link makes at most five tokens in all;
//! - it reads counts, token metadata and request errors, never a person or a group.
//!
//! A link makes tokens only while the directory is `observing` (an owner who switched it, or
//! paused it, gets `409 directory_not_observing` for the link's mint and the state says the step
//! is not available). With `SCIM_ENABLED` off every route answers `409 scim_unavailable` and the
//! state says the step is not available. The token is in the answer that makes it and nowhere else.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use lullaby_storage::scim::DirectoryState;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::scim_admin;
use super::setup_portal::{with_no_store, SetupContext};
use crate::error::ApiError;
use crate::AppState;

fn fresh_code_required() -> ApiError {
    ApiError::coded(
        StatusCode::FORBIDDEN,
        "fresh_code_required",
        "Enter a new code from your email first",
    )
}

/// The checks every write makes, in this order: the switch, then the fresh code.
fn require_write(state: &AppState, ctx: &SetupContext) -> Result<(), ApiError> {
    scim_admin::require_enabled(state)?;
    if ctx.fresh {
        Ok(())
    } else {
        Err(fresh_code_required())
    }
}

/// The step as `GET /setup/state` and `GET /setup/scim` show it: whether it can run, and the
/// directory's counts, this link's own tokens and the last twenty request errors. `{"available":
/// false}` while `SCIM_ENABLED` is off; `"directory": null` before one exists.
pub(super) async fn scim_body(state: &AppState, ctx: &SetupContext) -> Result<Value, ApiError> {
    if !state.config.security.scim_enabled {
        return Ok(json!({ "available": false }));
    }
    let Some(directory) = state.storage.scim().directory_for_org(ctx.org_id).await? else {
        return Ok(json!({ "available": true, "directory": null }));
    };
    // A link's token only watches: once the directory is anything but `observing` (an owner
    // switched it, or paused it), the step cannot run and the wizard does not offer the mint.
    if directory.state() != DirectoryState::Observing {
        return Ok(json!({ "available": false, "reason": "directory_not_observing" }));
    }
    let mut summary = scim_admin::summary(state, &directory).await?;
    // Only the tokens this link made are listed; the rest are counted, never described.
    let mine = json!(ctx.link_id);
    let all = summary["tokens"].as_array().cloned().unwrap_or_default();
    let other_live = all
        .iter()
        .filter(|t| t["via_setup_link"] != mine && t["revoked_at"].is_null())
        .count();
    let own: Vec<Value> = all
        .into_iter()
        .filter(|t| t["via_setup_link"] == mine)
        .map(|mut t| {
            if let Some(fields) = t.as_object_mut() {
                fields.remove("via_setup_link");
            }
            t
        })
        .collect();
    summary["tokens"] = json!(own);
    summary["other_live_tokens"] = json!(other_live);
    Ok(json!({ "available": true, "directory": summary }))
}

/// `GET /setup/scim`: the step's state. Needs no fresh code.
pub async fn setup_scim_state(
    State(state): State<AppState>,
    Extension(ctx): Extension<SetupContext>,
) -> Result<Response, ApiError> {
    scim_admin::require_enabled(&state)?;
    let body = scim_body(&state, &ctx).await?;
    Ok(with_no_store(Json(body).into_response()))
}

/// `POST /setup/scim/directory` (fresh code) -> `201 {id, base_url, state}`; `409
/// directory_exists` when the organization already has one.
pub async fn setup_create_directory(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(ctx): Extension<SetupContext>,
) -> Result<Response, ApiError> {
    require_write(&state, &ctx)?;
    let org = scim_admin::org_of(&state, ctx.org_id).await?;
    let mut tx = state.storage.begin().await?;
    let (directory, change) =
        scim_admin::create_directory(&state, &mut tx, ctx.actor(), ctx.org_id).await?;
    tx.commit().await.map_err(ApiError::internal_from)?;
    scim_admin::announce(&state, &headers, &org, ctx.actor(), None, change).await;
    let body = json!({
        "id": directory.id,
        "base_url": crate::scim::discovery::base_url(&state, directory.id),
        "state": directory.state,
    });
    Ok(with_no_store(
        (StatusCode::CREATED, Json(body)).into_response(),
    ))
}

#[derive(Debug, Default, Deserialize)]
pub struct TokenRequest {
    label: Option<String>,
}

/// `POST /setup/scim/tokens {label?}` (fresh code) -> `201 {id, token, label, created_at}`. The
/// token is in this answer and nowhere else; only its SHA-256 is stored.
pub async fn setup_create_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(ctx): Extension<SetupContext>,
    body: Option<Json<TokenRequest>>,
) -> Result<Response, ApiError> {
    require_write(&state, &ctx)?;
    let label = scim_admin::clean_label(body.as_ref().and_then(|b| b.label.as_deref()))?;
    let org = scim_admin::org_of(&state, ctx.org_id).await?;
    let directory = state
        .storage
        .scim()
        .directory_for_org(ctx.org_id)
        .await?
        .ok_or_else(scim_admin::directory_not_found)?;
    let mut tx = state.storage.begin().await?;
    let (made, change) =
        scim_admin::create_token(&state, &mut tx, ctx.actor(), directory.id, label.as_deref())
            .await?;
    tx.commit().await.map_err(ApiError::internal_from)?;
    scim_admin::announce(&state, &headers, &org, ctx.actor(), None, change).await;
    let body = json!({
        "id": made.token.id,
        "token": made.secret,
        "label": made.token.label,
        "created_at": made.token.created_at,
    });
    Ok(with_no_store(
        (StatusCode::CREATED, Json(body)).into_response(),
    ))
}

/// `DELETE /setup/scim/tokens/:token_id` (fresh code) -> `204`. Only a token this link made;
/// anyone else's is `404 token_not_found`, as if it did not exist.
pub async fn setup_revoke_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(ctx): Extension<SetupContext>,
    Path(token_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    require_write(&state, &ctx)?;
    let org = scim_admin::org_of(&state, ctx.org_id).await?;
    let directory = state
        .storage
        .scim()
        .directory_for_org(ctx.org_id)
        .await?
        .ok_or_else(scim_admin::directory_not_found)?;
    let mut tx = state.storage.begin().await?;
    let (_, change) =
        scim_admin::revoke_token(&state, &mut tx, ctx.actor(), directory.id, token_id).await?;
    tx.commit().await.map_err(ApiError::internal_from)?;
    scim_admin::announce(&state, &headers, &org, ctx.actor(), None, change).await;
    Ok(with_no_store(StatusCode::NO_CONTENT.into_response()))
}
