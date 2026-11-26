//! `/Users` (RFC 7644 §3.4 to 3.6): the read side in E3a; create, replace, patch and delete land
//! in E3b and E3c.

use std::collections::HashMap;

use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use lullaby_storage::scim::{UserCond, UserQuery};
use scim_v2::models::errors::ScimType;
use serde_json::{json, Value};
use uuid::Uuid;

use super::discovery::MAX_RESULTS;
use super::errors::{scim_json, ScimError};
use super::filter_sql::user_conditions;
use super::middleware::ScimContext;
use super::resource::{render_user, Selection};
use crate::AppState;

/// What `count` means when the client sends none.
const DEFAULT_COUNT: i64 = 100;

/// `count` of a list request: a missing value is 100, a negative one is 0 (only the total), and
/// anything above 200 is 200 (RFC 7644 §3.4.2.4).
pub fn clamp_count(count: Option<i64>) -> i64 {
    match count {
        None => DEFAULT_COUNT,
        Some(c) => c.clamp(0, MAX_RESULTS),
    }
}

fn param<'a>(params: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn int(params: &HashMap<String, String>, name: &str) -> Option<i64> {
    param(params, name).and_then(|v| v.trim().parse().ok())
}

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, "A SCIM request failed in storage");
    ScimError::internal().into_response()
}

/// `GET /Users`: filter, `startIndex` (1-based), `count`, `attributes`, `excludedAttributes`.
pub async fn list_users(
    State(state): State<AppState>,
    Extension(ctx): Extension<ScimContext>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let conditions: Vec<UserCond> = match param(&params, "filter") {
        None => Vec::new(),
        Some(raw) => match user_conditions(raw) {
            Ok(c) => c,
            Err(e) => {
                return ScimError::bad_request(ScimType::InvalidFilter, e.detail()).into_response()
            }
        },
    };
    let start = int(&params, "startIndex").unwrap_or(1).max(1);
    let count = clamp_count(int(&params, "count"));
    let query = UserQuery {
        conditions,
        offset: start - 1,
        limit: count,
    };
    let scim = state.storage.scim();
    let (total, rows) = match scim.list_users(ctx.directory_id, &query).await {
        Ok(r) => r,
        Err(e) => return internal(e),
    };
    let ids: Vec<Uuid> = rows.iter().map(|u| u.id).collect();
    let groups = match scim.groups_of_users(ctx.directory_id, &ids).await {
        Ok(g) => g,
        Err(e) => return internal(e),
    };
    let select = Selection::from_query(&params);
    let resources: Vec<Value> = rows
        .iter()
        .map(|u| {
            let mine: Vec<_> = groups.iter().filter(|g| g.scim_user_id == u.id).collect();
            select.apply(render_user(&state, u, &mine))
        })
        .collect();
    scim_json(
        StatusCode::OK,
        &json!({
            "schemas": [scim_v2::schema_urns::LIST_RESPONSE],
            "totalResults": total,
            "startIndex": start,
            "itemsPerPage": resources.len(),
            "Resources": resources,
        }),
    )
}

/// `GET /Users/:id`. Another directory's id and a deleted user are `404`.
pub async fn get_user(
    State(state): State<AppState>,
    Extension(ctx): Extension<ScimContext>,
    Path((_, id)): Path<(Uuid, String)>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let Ok(id) = Uuid::parse_str(&id) else {
        return ScimError::not_found("No such user.").into_response();
    };
    let scim = state.storage.scim();
    let user = match scim.user(ctx.directory_id, id).await {
        Ok(Some(u)) if u.deleted_at.is_none() => u,
        Ok(_) => return ScimError::not_found("No such user.").into_response(),
        Err(e) => return internal(e),
    };
    let groups = match scim.groups_of_users(ctx.directory_id, &[user.id]).await {
        Ok(g) => g,
        Err(e) => return internal(e),
    };
    let mine: Vec<_> = groups.iter().collect();
    scim_json(
        StatusCode::OK,
        &Selection::from_query(&params).apply(render_user(&state, &user, &mine)),
    )
}

// ---- the write side (E3b) ----------------------------------------------------------------

use axum::body::Bytes;
use axum::http::{header, HeaderValue};
use lullaby_common::audit::key as audit_key;
use lullaby_storage::scim::{DirectoryState, NewScimUser, ScimUser, UserUpdate, UserWriteError};

use super::audit as scim_audit;
use super::matching::{self, Outcome};
use super::patch::{self, PatchFail};
use super::resource::ParsedUser;
use super::types::{PatchError, PatchRequest};

/// The body of a write: JSON whatever its media type (Entra sends `application/scim+json`, Okta
/// `application/json`).
pub(super) fn body_json(bytes: &Bytes) -> Result<Value, ScimError> {
    serde_json::from_slice(bytes)
        .map_err(|_| ScimError::bad_request(ScimType::InvalidSyntax, "The body is not valid JSON."))
}

fn state_of(ctx: &ScimContext) -> DirectoryState {
    DirectoryState::parse(&ctx.state).unwrap_or(DirectoryState::Paused)
}

fn write_error(e: UserWriteError) -> ScimError {
    match e {
        UserWriteError::UserNameTaken => {
            ScimError::conflict_uniqueness("userName is already taken.")
        }
        UserWriteError::ExternalIdTaken => {
            ScimError::conflict_uniqueness("externalId is already taken.")
        }
        UserWriteError::AccountTaken | UserWriteError::DirectoryNotFound => {
            tracing::error!("A directory user write broke an internal rule");
            ScimError::internal()
        }
        UserWriteError::Storage(e) => {
            tracing::error!(error = %e, "A directory user write failed in storage");
            ScimError::internal()
        }
    }
}

fn storage_failure(e: impl std::fmt::Display) -> ScimError {
    tracing::error!(error = %e, "A SCIM write failed in storage");
    ScimError::internal()
}

/// What matching made of a directory user: the account it holds, if any, and its link state.
pub(crate) struct Resolved {
    pub(crate) user_id: Option<Uuid>,
    pub(crate) link_state: &'static str,
}

/// Carry out a matching outcome on the caller's transaction: a `CreateAccount` makes the managed
/// account. Creating is the only write to the accounts tables SCIM ever makes.
pub(crate) async fn resolve(
    state: &AppState,
    conn: &mut lullaby_storage::PgConnection,
    org_id: Uuid,
    outcome: Outcome,
    email: Option<&str>,
    display_name: Option<&str>,
) -> Result<Resolved, ScimError> {
    let user_id = match outcome {
        Outcome::CreateAccount => {
            let email = email.ok_or_else(ScimError::internal)?;
            let account = crate::handlers::managed_account::create_in(
                state,
                conn,
                org_id,
                email,
                display_name.map(str::to_string),
            )
            .await
            .map_err(storage_failure)?;
            Some(account.id)
        }
        Outcome::Owned { user_id, .. } => Some(user_id),
        _ => None,
    };
    Ok(Resolved {
        user_id,
        link_state: outcome.link_state(),
    })
}

/// The audit metadata of a person's write: where matching left them, and why an address was not
/// used when the document listed several that could not be told apart.
fn link_metadata(link_state: &str, email_note: Option<&str>) -> serde_json::Value {
    match email_note {
        Some(note) => json!({ "link_state": link_state, "email": note }),
        None => json!({ "link_state": link_state }),
    }
}

/// A write that held an account another live user of the directory already holds stores the
/// person as a `conflict` that holds none.
fn conflict() -> Resolved {
    Resolved {
        user_id: None,
        link_state: "conflict",
    }
}

fn location(state: &AppState, ctx: &ScimContext, id: Uuid) -> Option<HeaderValue> {
    HeaderValue::from_str(&format!(
        "{}/Users/{id}",
        super::discovery::base_url(state, ctx.directory_id)
    ))
    .ok()
}

/// `POST /Users`: store the person, match their address, and (in an authoritative directory)
/// create the managed account and queue the worker.
pub async fn create_user(
    State(state): State<AppState>,
    Extension(ctx): Extension<ScimContext>,
    body: Bytes,
) -> Response {
    let parsed = match body_json(&body).and_then(|d| ParsedUser::parse(&d)) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    let directory_state = state_of(&ctx);
    let scim = state.storage.scim();
    let mut tx = match state.storage.begin().await {
        Ok(tx) => tx,
        Err(e) => return internal(e),
    };
    if let Some(email) = &parsed.work_email {
        if let Err(e) = scim.lock_email_in(&mut tx, email).await {
            return internal(e);
        }
    }
    let outcome = match matching::decide(
        &state,
        ctx.organization_id,
        directory_state,
        parsed.work_email.as_deref(),
    )
    .await
    {
        Ok(o) => o,
        Err(e) => return e.into_response(),
    };
    let resolved = match resolve(
        &state,
        &mut tx,
        ctx.organization_id,
        outcome,
        parsed.work_email.as_deref(),
        parsed.display_name.as_deref(),
    )
    .await
    {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let insert = |resolved: &Resolved| NewScimUser {
        directory_id: ctx.directory_id,
        user_id: resolved.user_id,
        user_name: &parsed.user_name,
        external_id: parsed.external_id.as_deref(),
        work_email: parsed.work_email.as_deref(),
        active: parsed.active,
        display_name: parsed.display_name.as_deref(),
        link_state: resolved.link_state,
        resource: &parsed.resource,
    };
    let (row, link_state) = match scim.insert_user_in(&mut tx, &insert(&resolved)).await {
        Ok(row) => (row, resolved.link_state),
        // Another live user of the directory already holds this account: nobody holds it twice.
        Err(UserWriteError::AccountTaken) => {
            let fallback = conflict();
            match scim.insert_user_in(&mut tx, &insert(&fallback)).await {
                Ok(row) => (row, fallback.link_state),
                Err(e) => return write_error(e).into_response(),
            }
        }
        Err(e) => return write_error(e).into_response(),
    };
    if directory_state == DirectoryState::Authoritative {
        if let Err(e) = scim.enqueue_in(&mut tx, ctx.directory_id, row.id).await {
            return internal(e);
        }
    }
    if let Err(e) = tx.commit().await {
        return internal(e);
    }
    scim_audit::record(
        &state,
        scim_audit::event(
            &ctx,
            audit_key::DIRECTORY_USER_CREATED,
            "scim_user",
            row.id,
            link_metadata(link_state, parsed.email_note),
        ),
    )
    .await;
    created(&state, &ctx, &row).await
}

async fn created(state: &AppState, ctx: &ScimContext, row: &ScimUser) -> Response {
    let mut res = scim_json(StatusCode::CREATED, &render_user(state, row, &[]));
    if let Some(l) = location(state, ctx, row.id) {
        res.headers_mut().insert(header::LOCATION, l);
    }
    res
}

/// Everything a replace or a patch ends with: the new projected state, the link the row keeps
/// or earns, and the worker queued in an authoritative directory.
pub(super) async fn store_update<F>(
    state: &AppState,
    ctx: &ScimContext,
    id: Uuid,
    build: F,
) -> Response
where
    F: FnOnce(&ScimUser) -> Result<ParsedUser, ScimError>,
{
    let directory_state = state_of(ctx);
    let scim = state.storage.scim();
    let mut tx = match state.storage.begin().await {
        Ok(tx) => tx,
        Err(e) => return internal(e),
    };
    let current = match scim
        .live_user_for_update_in(&mut tx, ctx.directory_id, id)
        .await
    {
        Ok(Some(u)) => u,
        Ok(None) => return ScimError::not_found("No such user.").into_response(),
        Err(e) => return internal(e),
    };
    // The new document is built from the row as it is under the lock, so two patches at once
    // both apply.
    let parsed = match build(&current) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    // A directory user that holds an account keeps it whatever the address becomes: a replace or
    // a patch never moves it to another account and never unlinks it, and SCIM never edits the
    // account's credentials. The others are matched again on the new address.
    let holds_account =
        current.user_id.is_some() && matches!(current.link_state.as_str(), "linked" | "created");
    let resolved = if holds_account {
        Resolved {
            user_id: current.user_id,
            link_state: if current.link_state == "linked" {
                "linked"
            } else {
                "created"
            },
        }
    } else {
        if let Some(email) = &parsed.work_email {
            if let Err(e) = scim.lock_email_in(&mut tx, email).await {
                return internal(e);
            }
        }
        let outcome = match matching::decide(
            state,
            ctx.organization_id,
            directory_state,
            parsed.work_email.as_deref(),
        )
        .await
        {
            Ok(o) => o,
            Err(e) => return e.into_response(),
        };
        match resolve(
            state,
            &mut tx,
            ctx.organization_id,
            outcome,
            parsed.work_email.as_deref(),
            parsed.display_name.as_deref(),
        )
        .await
        {
            Ok(r) => r,
            Err(e) => return e.into_response(),
        }
    };
    let write = |resolved: &Resolved| UserUpdate {
        user_id: resolved.user_id,
        user_name: &parsed.user_name,
        external_id: parsed.external_id.as_deref(),
        work_email: parsed.work_email.as_deref(),
        active: parsed.active,
        display_name: parsed.display_name.as_deref(),
        link_state: resolved.link_state,
        resource: &parsed.resource,
    };
    let (row, link_state) = match scim
        .update_user_in(&mut tx, ctx.directory_id, id, &write(&resolved))
        .await
    {
        Ok(Some(row)) => (row, resolved.link_state),
        Ok(None) => return ScimError::not_found("No such user.").into_response(),
        Err(UserWriteError::AccountTaken) => {
            let fallback = conflict();
            match scim
                .update_user_in(&mut tx, ctx.directory_id, id, &write(&fallback))
                .await
            {
                Ok(Some(row)) => (row, fallback.link_state),
                Ok(None) => return ScimError::not_found("No such user.").into_response(),
                Err(e) => return write_error(e).into_response(),
            }
        }
        Err(e) => return write_error(e).into_response(),
    };
    let changed_key = current.user_name != row.user_name || current.work_email != row.work_email;
    let changed_link = current.link_state != link_state || current.user_id != row.user_id;
    // Every write to a person of an authoritative directory queues them (the pending index
    // coalesces), a profile-only one too: `scim_enqueue_account` (migration 099) skips a row a
    // request holds locked, on the word that this request queues its own person.
    if directory_state == DirectoryState::Authoritative {
        if let Err(e) = scim.enqueue_in(&mut tx, ctx.directory_id, row.id).await {
            return internal(e);
        }
    }
    let activation = match carry_out_activation(state, ctx, &mut tx, &row, current.active).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(e) = tx.commit().await {
        return internal(e);
    }
    after_activation(state, ctx, activation).await;
    if changed_key || changed_link {
        scim_audit::record(
            state,
            scim_audit::event(
                ctx,
                audit_key::DIRECTORY_USER_UPDATED,
                "scim_user",
                row.id,
                link_metadata(link_state, parsed.email_note),
            ),
        )
        .await;
    }
    let groups = scim
        .groups_of_users(ctx.directory_id, &[row.id])
        .await
        .unwrap_or_default();
    let mine: Vec<_> = groups.iter().collect();
    scim_json(StatusCode::OK, &render_user(state, &row, &mine))
}

/// What the activation change of a person did beyond the directory row.
struct Activation {
    hooks: Vec<lullaby_storage::PendingHook>,
    /// The directory deactivated a person it may not touch (an owner).
    exempt: bool,
}

/// In an authoritative directory the deactivation or reactivation of a person who holds an account
/// is carried out **in the request's own transaction** (seat, sessions, account per the Q1 rule,
/// the audit row last). `observing` records only. Call it as the last write before the commit.
async fn carry_out_activation(
    state: &AppState,
    ctx: &ScimContext,
    conn: &mut lullaby_storage::PgConnection,
    row: &ScimUser,
    was_active: bool,
) -> Result<Activation, Response> {
    let none = Activation {
        hooks: Vec::new(),
        exempt: false,
    };
    let Some(account) = row.user_id else {
        return Ok(none);
    };
    if state_of(ctx) != DirectoryState::Authoritative || was_active == row.active {
        return Ok(none);
    }
    let fail = |e: crate::error::ApiError| internal(e.message());
    if row.active {
        let (_, hooks) = crate::handlers::scim_deactivate::reactivate_in(
            state,
            conn,
            ctx.directory_id,
            ctx.organization_id,
            row.id,
            account,
        )
        .await
        .map_err(fail)?;
        Ok(Activation {
            hooks,
            exempt: false,
        })
    } else {
        let (done, hooks) = crate::handlers::scim_deactivate::deactivate_in(
            state,
            conn,
            ctx.directory_id,
            ctx.organization_id,
            row.id,
            account,
        )
        .await
        .map_err(fail)?;
        Ok(Activation {
            hooks,
            exempt: done.exempt,
        })
    }
}

/// After the commit: send the hook the audit row fired, and tell the owners about an exempt person
/// the directory asked to deactivate (nothing was changed for them).
async fn after_activation(state: &AppState, ctx: &ScimContext, activation: Activation) {
    for hook in activation.hooks {
        state.storage.audit().dispatch_pending(hook).await;
    }
    if activation.exempt {
        if let Ok(Some(org)) = state
            .storage
            .organizations()
            .get_organization(ctx.organization_id)
            .await
        {
            crate::handlers::security_alert::raise(
                state,
                &axum::http::HeaderMap::new(),
                crate::handlers::security_alert::Alert {
                    kind: crate::handlers::security_alert::AlertKind::DirectoryExemptPerson,
                    scope: crate::handlers::security_alert::Scope::Org(&org),
                    user_id: None,
                    method: None,
                    email: true,
                    extra: None,
                    actor: Some(lullaby_common::audit::AuditActor::system(format!(
                        "scim:{}",
                        ctx.directory_id
                    ))),
                },
            )
            .await;
        }
    }
}

/// `PUT /Users/:id`: replace the document.
pub async fn replace_user(
    State(state): State<AppState>,
    Extension(ctx): Extension<ScimContext>,
    Path((_, id)): Path<(Uuid, String)>,
    body: Bytes,
) -> Response {
    let Ok(id) = Uuid::parse_str(&id) else {
        return ScimError::not_found("No such user.").into_response();
    };
    let parsed = match body_json(&body).and_then(|d| ParsedUser::parse(&d)) {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };
    store_update(&state, &ctx, id, |_| Ok(parsed)).await
}

/// `PATCH /Users/:id` (RFC 7644 §3.5.2): the operations are applied, in order, to the stored
/// document, which is then validated and stored as a replace is.
pub async fn patch_user(
    State(state): State<AppState>,
    Extension(ctx): Extension<ScimContext>,
    Path((_, id)): Path<(Uuid, String)>,
    body: Bytes,
) -> Response {
    let Ok(id) = Uuid::parse_str(&id) else {
        return ScimError::not_found("No such user.").into_response();
    };
    let request = match body_json(&body).and_then(|d| patch_request(&d)) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let render_state = state.clone();
    store_update(&state, &ctx, id, move |current| {
        let mut doc = render_user(&render_state, current, &[]);
        apply_patch(&mut doc, &request)?;
        // The user name is required and cannot be removed (RFC 7644 section 3.5.2.2).
        if doc
            .get("userName")
            .and_then(Value::as_str)
            .is_none_or(|s| s.trim().is_empty())
        {
            return Err(ScimError::bad_request(
                ScimType::Mutability,
                "userName is required and cannot be removed.",
            ));
        }
        ParsedUser::parse(&doc)
    })
    .await
}

/// A PATCH body as a typed request, its failures as SCIM errors.
pub(super) fn patch_request(doc: &Value) -> Result<PatchRequest, ScimError> {
    PatchRequest::parse(doc).map_err(|e| match e {
        PatchError::InvalidSyntax(detail) => {
            ScimError::bad_request(ScimType::InvalidSyntax, detail)
        }
        PatchError::InvalidPath => {
            ScimError::bad_request(ScimType::InvalidPath, "The path is not valid.")
        }
        PatchError::NoTarget => ScimError::bad_request(ScimType::NoTarget, "remove needs a path."),
        PatchError::InvalidValue(detail) => ScimError::bad_request(ScimType::InvalidValue, detail),
        PatchError::TooManyOperations => ScimError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            None,
            "A PATCH may carry at most 1,000 operations.",
        ),
    })
}

/// Apply a request to a document, its failures as SCIM errors.
pub(super) fn apply_patch(doc: &mut Value, request: &PatchRequest) -> Result<(), ScimError> {
    patch::apply(doc, request).map_err(|e| match e {
        PatchFail::NoTarget => {
            ScimError::bad_request(ScimType::NoTarget, "The path matches nothing.")
        }
        PatchFail::InvalidPath => {
            ScimError::bad_request(ScimType::InvalidPath, "The path does not fit the document.")
        }
        PatchFail::InvalidValue => ScimError::bad_request(
            ScimType::InvalidValue,
            "The value does not fit the attribute.",
        ),
    })
}

/// `DELETE /Users/:id` (Entra sends it after a hard delete): the row is soft-deleted (QE4), it
/// leaves its groups, and a retried delete is `404`. Nothing is hard-deleted.
pub async fn delete_user(
    State(state): State<AppState>,
    Extension(ctx): Extension<ScimContext>,
    Path((_, id)): Path<(Uuid, String)>,
) -> Response {
    let Ok(id) = Uuid::parse_str(&id) else {
        return ScimError::not_found("No such user.").into_response();
    };
    let directory_state = state_of(&ctx);
    let scim = state.storage.scim();
    let mut tx = match state.storage.begin().await {
        Ok(tx) => tx,
        Err(e) => return internal(e),
    };
    let before = match scim
        .live_user_for_update_in(&mut tx, ctx.directory_id, id)
        .await
    {
        Ok(Some(u)) => u,
        Ok(None) => return ScimError::not_found("No such user.").into_response(),
        Err(e) => return internal(e),
    };
    let gone = match scim
        .soft_delete_user_in(&mut tx, ctx.directory_id, id)
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return ScimError::not_found("No such user.").into_response(),
        Err(e) => return internal(e),
    };
    if let Err(e) = scim
        .remove_memberships_of_in(&mut tx, ctx.directory_id, id)
        .await
    {
        return internal(e);
    }
    if directory_state == DirectoryState::Authoritative {
        if let Err(e) = scim.enqueue_in(&mut tx, ctx.directory_id, id).await {
            return internal(e);
        }
    }
    // The person is gone from the directory: the same as a deactivation, in this transaction.
    let activation = match carry_out_activation(&state, &ctx, &mut tx, &gone, before.active).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(e) = tx.commit().await {
        return internal(e);
    }
    after_activation(&state, &ctx, activation).await;
    scim_audit::record(
        &state,
        scim_audit::event(
            &ctx,
            audit_key::DIRECTORY_USER_DELETED,
            "scim_user",
            id,
            json!({}),
        ),
    )
    .await;
    StatusCode::NO_CONTENT.into_response()
}
