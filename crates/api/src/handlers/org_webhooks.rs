//! An organization's own webhooks (migration 108, `docs/designs/org-webhooks.md`).
//!
//! Every route is behind `auth_middleware`, declared `Refuse` for a session bound to an
//! organization's IdP (`route_policy.rs`), and checked by `require_credential_admin`: an active
//! seat held **directly** in the organization with `org:credentials:write` (no scope inherited from
//! a parent: a parent's administrator cannot manage a child's hooks, though a parent's hook hears
//! its children's events), or a platform administrator, who may only read here (a platform
//! administrator lists, suspends, lifts and deletes through `/admin/webhooks`).
//!
//! - `GET    /organizations/:org_id/webhooks`: the hooks, the events a hook may select (the
//!   published allow-list) and the cap.
//! - `POST   /organizations/:org_id/webhooks` `{url, events, include_pii?, enabled?, description?}`:
//!   `201`, with the signing secret, the one time it is shown. The route generates the secret.
//! - `GET    /organizations/:org_id/webhooks/:id`
//! - `PATCH  /organizations/:org_id/webhooks/:id` `{url?, events?, enabled?, include_pii?,
//!   description?}`
//! - `DELETE /organizations/:org_id/webhooks/:id`
//! - `POST   /organizations/:org_id/webhooks/:id/rotate-secret`: the new secret, once.
//! - `POST   /organizations/:org_id/webhooks/:id/test`: one `Test` event, sent now.
//! - `GET    /organizations/:org_id/webhooks/:id/deliveries?cursor=&limit=`
//! - `POST   /organizations/:org_id/webhooks/:id/deliveries/:delivery_id/replay`: the event is
//!   rebuilt from its audit row with the hook's current `include_pii`.
//!
//! Every write spends a proof of the anchored purpose [`PURPOSE`] (a passkey or the authenticator
//! app, anchored for this organization). The rules that decide what a hook may carry:
//!
//! - **Events** come from `HookEvent::organization_selectable` (organization, membership,
//!   invitation, role, SSO, directory and the owner-audience alerts). An empty list is refused.
//!   Delivery is filtered again by audit key (`organization_hook_keys`).
//! - **Personal data** (`include_pii`): only the organization's primary owner (`owner_id`) may set
//!   it, change the URL of a hook that has it, or switch such a hook back on.
//! - **URLs** are `https` and never name a loopback, private or link-local address (checked here
//!   and again, per hook, whenever a delivery is sent).
//! - **A suspension** (by a platform administrator, or by the worker after fifty failed deliveries
//!   in a row) is sticky: nothing here clears it, and a suspended hook is not tested or replayed.
//! - At most five hooks per organization, and 20 creates, tests and replays an hour.
//!
//! An audit event names the organization and carries ids and field names; a URL or a secret is
//! never recorded.

use axum::{
    extract::{rejection::JsonRejection, Path, Query, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use treato_auth_core::webhook::{generate_secret, validate_webhook_url_in};
use treato_auth_core::Claims;
use treato_common::audit::{key as audit_key, AuditActor, AuditEvent, AuditTarget};
use treato_common::webhook::HookEvent;
use treato_common::Organization;
use treato_storage::webhooks::{
    CreateOrgHook, NewOrgWebhook, ReplayOrgDelivery, UpdateOrgHook, WebhookUpdate, MAX_ORG_HOOKS,
};
use uuid::Uuid;

use super::console_audit;
use super::organizations::{load_active_org, load_org, require_credential_admin, CredentialAccess};
use super::webhooks_admin::{
    CreatedWebhookResponse, DeliveriesQuery, DeliveriesResponse, ReplayResponse,
    RotatedSecretResponse, TestResponse, WebhookView,
};
use crate::error::ApiError;
use crate::AppState;

/// The step-up purpose of every write. Anchored: a passkey or the authenticator app, anchored for
/// the organization the request names.
pub const PURPOSE: &str = "org_webhook_change";
const MAX_DESCRIPTION_LEN: usize = 200;
/// Creates, tests and replays one organization may make an hour.
const ACTIONS_PER_ORG_PER_HOUR: u32 = 20;
const ACTION_WINDOW_SECS: u64 = 3600;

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

fn not_found() -> ApiError {
    coded(
        StatusCode::NOT_FOUND,
        "webhook_not_found",
        "Webhook not found",
    )
}

fn owner_required() -> ApiError {
    coded(
        StatusCode::FORBIDDEN,
        "owner_required",
        "Only the organization's primary owner can send personal data to a webhook, or change \
         the address of a webhook that does",
    )
}

/// Only a seat writes; a platform administrator reads here.
fn require_seat(access: CredentialAccess) -> Result<(), ApiError> {
    match access {
        CredentialAccess::Seat => Ok(()),
        CredentialAccess::Platform => Err(coded(
            StatusCode::FORBIDDEN,
            "seat_required",
            "Only a seat holder of the organization can change its webhooks. A platform \
             administrator lists, suspends and deletes them in the console",
        )),
    }
}

/// The organization, whatever its status: `404 organization_not_found` (coded).
async fn existing_org(state: &AppState, org_id: Uuid) -> Result<Organization, ApiError> {
    load_org(state, org_id).await.map_err(ApiError::into_coded)
}

/// The caller's access, for a read: a seat, or a platform administrator on an organization that
/// exists.
async fn reader(
    state: &AppState,
    caller: Uuid,
    org_id: Uuid,
) -> Result<(CredentialAccess, Organization), ApiError> {
    let access = require_credential_admin(state, caller, org_id).await?;
    let org = existing_org(state, org_id).await?;
    Ok((access, org))
}

/// The caller's access for a write: a seat, on an `active` organization.
async fn writer(state: &AppState, caller: Uuid, org_id: Uuid) -> Result<Organization, ApiError> {
    require_seat(require_credential_admin(state, caller, org_id).await?)?;
    load_active_org(state, org_id)
        .await
        .map_err(ApiError::into_coded)
}

fn check_description(description: Option<&str>) -> Result<(), ApiError> {
    match description {
        Some(d) if d.chars().count() > MAX_DESCRIPTION_LEN || d.chars().any(char::is_control) => {
            Err(coded(
                StatusCode::BAD_REQUEST,
                "invalid_description",
                "The description is too long",
            ))
        }
        _ => Ok(()),
    }
}

/// An organization's webhook is `https` and never names this machine or a private network, in
/// any environment (the sender checks again for every delivery).
fn check_url(url: &str) -> Result<(), ApiError> {
    validate_webhook_url_in(url, false).map_err(|why| {
        let why = if why.contains("https") || why.contains("private") {
            why
        } else {
            "url is not valid"
        };
        coded(StatusCode::BAD_REQUEST, "invalid_webhook_url", why)
    })?;
    // `validate_webhook_url_in` lets plain http to nothing but loopback, which it refused above;
    // say it plainly for the one case it leaves.
    if !url.starts_with("https://") {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_webhook_url",
            "url must use https",
        ));
    }
    Ok(())
}

/// Wire names to events an organization may select: non-empty, each in the catalogue and in the
/// organization allow-list, without duplicates.
fn parse_events(names: &[String]) -> Result<Vec<HookEvent>, ApiError> {
    if names.is_empty() {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "events_required",
            "Choose at least one event",
        ));
    }
    let mut events = Vec::with_capacity(names.len());
    for name in names {
        let event = HookEvent::parse(name).ok_or_else(|| {
            coded(
                StatusCode::BAD_REQUEST,
                "unknown_hook_event",
                "events must be names from the hook event catalogue",
            )
        })?;
        if !event.organization_selectable() {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "event_not_allowed",
                "An organization cannot subscribe to that event",
            ));
        }
        if !events.contains(&event) {
            events.push(event);
        }
    }
    Ok(events)
}

/// Count one create, test or replay against the organization's budget; `429` when it is spent.
async fn take_budget(state: &AppState, org_id: Uuid) -> Result<(), ApiError> {
    let (allowed, _) = state
        .storage
        .audit()
        .check_email_rate_limit(
            &format!("org_webhooks:{org_id}"),
            ACTION_WINDOW_SECS,
            ACTIONS_PER_ORG_PER_HOUR,
        )
        .await?;
    if allowed {
        Ok(())
    } else {
        Err(coded(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many webhook changes for this organization. Try again later.",
        ))
    }
}

/// Spend the anchored proof for this organization: `403 step_up_required` without one. Always on
/// (it does not follow the console's step-up switch).
async fn spend_proof(
    state: &AppState,
    headers: &HeaderMap,
    user_id: Uuid,
    claims: &Claims,
    org_id: Uuid,
) -> Result<Option<String>, ApiError> {
    let session_id = claims
        .sid
        .as_deref()
        .and_then(|sid| Uuid::parse_str(sid).ok())
        .ok_or_else(|| {
            ApiError::forbidden("step_up_required", super::console_guard::STEP_UP_REQUIRED)
        })?;
    let mut tx = state.storage.begin().await?;
    let spent = super::step_up::spend_account_proof_for_org_in(
        state, &mut tx, headers, user_id, session_id, PURPOSE, org_id,
    )
    .await?;
    tx.commit().await.map_err(ApiError::internal_from)?;
    Ok(spent.method)
}

/// The hook as this caller sees it: a seat reads the whole address, a platform administrator only
/// `scheme://host`.
///
/// `suspended_by` is `system` (the worker) or `platform`: the organization is not told which
/// administrator suspended its hook.
fn view(mut hook: treato_storage::webhooks::Webhook, access: CredentialAccess) -> WebhookView {
    if access == CredentialAccess::Seat {
        if let Some(by) = hook.suspended_by.as_mut() {
            if by != treato_storage::webhooks::SUSPENDED_BY_SYSTEM {
                *by = "platform".to_string();
            }
        }
    }
    WebhookView::new(hook, access == CredentialAccess::Seat)
}

/// Record a change that is already committed: a failed write is logged, not an error.
async fn audit(
    state: &AppState,
    headers: &HeaderMap,
    actor: Uuid,
    audit_key: &str,
    org_id: Uuid,
    webhook_id: Uuid,
    metadata: serde_json::Value,
) {
    let event = AuditEvent::new(audit_key)
        .actor(AuditActor::user(actor))
        .target(AuditTarget::new("webhook", webhook_id))
        .org(org_id)
        .metadata(metadata);
    let event =
        console_audit::with_request(console_audit::org_route_event(state, event).await, headers);
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(error = %e, key = audit_key, "Failed to audit an organization webhook change");
    }
}

// ---------------------------------------------------------------------------------------------
// Bodies
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct CreateBody {
    pub url: String,
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default)]
    pub include_pii: bool,
    pub enabled: Option<bool>,
    pub description: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PatchBody {
    pub url: Option<String>,
    pub events: Option<Vec<String>>,
    pub enabled: Option<bool>,
    pub include_pii: Option<bool>,
    pub description: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AllowedEvent {
    pub event: &'static str,
    pub description: &'static str,
}

#[derive(Debug, Serialize)]
pub struct ListResponse {
    pub webhooks: Vec<WebhookView>,
    /// The events a hook may select.
    pub allowed_events: Vec<AllowedEvent>,
    /// Hooks one organization may have.
    pub limit: i64,
    /// Whether the caller is the organization's primary owner, who alone may turn personal data on.
    pub can_send_personal_data: bool,
}

// ---------------------------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------------------------

/// GET /organizations/:org_id/webhooks
pub async fn list_webhooks(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<ListResponse>, ApiError> {
    let (access, org) = reader(&state, user_id, org_id).await?;
    let hooks = state.storage.webhooks().list_org_hooks(org_id).await?;
    Ok(Json(ListResponse {
        webhooks: hooks.into_iter().map(|h| view(h, access)).collect(),
        allowed_events: HookEvent::organization_selectable_events()
            .into_iter()
            .map(|e| AllowedEvent {
                event: e.as_str(),
                description: e.describe(),
            })
            .collect(),
        limit: MAX_ORG_HOOKS,
        can_send_personal_data: org.owner_id == user_id,
    }))
}

/// POST /organizations/:org_id/webhooks
pub async fn create_webhook(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    parsed: Result<Json<CreateBody>, JsonRejection>,
) -> Result<(StatusCode, Json<CreatedWebhookResponse>), ApiError> {
    let org = writer(&state, user_id, org_id).await?;
    let req = body(parsed)?;
    // Everything that can be refused for the request's own sake comes before the proof, so a
    // refused create leaves it usable: the address, the events, the owner rule, the cap, the
    // budget. (The store checks the cap again under its lock.)
    check_url(&req.url)?;
    check_description(req.description.as_deref())?;
    let events = parse_events(&req.events)?;
    if req.include_pii && org.owner_id != user_id {
        return Err(owner_required());
    }
    let webhooks = state.storage.webhooks();
    if webhooks.list_org_hooks(org_id).await?.len() as i64 >= MAX_ORG_HOOKS {
        return Err(limit_reached());
    }
    take_budget(&state, org_id).await?;
    let method = spend_proof(&state, &headers, user_id, &claims, org_id).await?;

    let id = Uuid::new_v4();
    let secret = generate_secret();
    let created = webhooks
        .create_org_hook(&NewOrgWebhook {
            id,
            organization_id: org_id,
            url: &req.url,
            secret: &secret,
            events: &events,
            include_pii: req.include_pii,
            enabled: req.enabled.unwrap_or(true),
            description: req.description.as_deref(),
            created_by: user_id,
        })
        .await?;
    let webhook = match created {
        CreateOrgHook::Created(w) => w,
        CreateOrgHook::LimitReached => return Err(limit_reached()),
        CreateOrgHook::OrganizationNotActive => {
            return Err(coded(
                StatusCode::CONFLICT,
                "organization_not_active",
                "Organization is not active",
            ))
        }
    };
    audit(
        &state,
        &headers,
        user_id,
        audit_key::ORGANIZATION_WEBHOOK_CREATED,
        org_id,
        id,
        json!({
            "events": webhook.events,
            "include_pii": webhook.include_pii,
            "enabled": webhook.enabled,
            "proof_method": method,
        }),
    )
    .await;
    tracing::info!(user_id = %user_id, organization_id = %org_id, webhook_id = %id, "Organization webhook created");
    Ok((
        StatusCode::CREATED,
        Json(CreatedWebhookResponse { webhook, secret }),
    ))
}

fn limit_reached() -> ApiError {
    coded(
        StatusCode::CONFLICT,
        "webhook_limit_reached",
        "This organization already has the most webhooks. Delete one first.",
    )
}

/// GET /organizations/:org_id/webhooks/:id
pub async fn get_webhook(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path((org_id, id)): Path<(Uuid, Uuid)>,
) -> Result<Json<WebhookView>, ApiError> {
    let (access, _) = reader(&state, user_id, org_id).await?;
    state
        .storage
        .webhooks()
        .get_org_hook(org_id, id)
        .await?
        .map(|hook| Json(view(hook, access)))
        .ok_or_else(not_found)
}

/// PATCH /organizations/:org_id/webhooks/:id
pub async fn update_webhook(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Path((org_id, id)): Path<(Uuid, Uuid)>,
    parsed: Result<Json<PatchBody>, JsonRejection>,
) -> Result<Json<WebhookView>, ApiError> {
    let org = writer(&state, user_id, org_id).await?;
    let req = body(parsed)?;
    let owner = org.owner_id == user_id;
    if req.include_pii == Some(true) && !owner {
        return Err(owner_required());
    }
    if let Some(url) = &req.url {
        check_url(url)?;
    }
    check_description(req.description.as_deref())?;
    let events = req.events.as_deref().map(parse_events).transpose()?;
    let mut changed = Vec::new();
    for (name, set) in [
        ("url", req.url.is_some()),
        ("events", events.is_some()),
        ("enabled", req.enabled.is_some()),
        ("include_pii", req.include_pii.is_some()),
        ("description", req.description.is_some()),
    ] {
        if set {
            changed.push(name);
        }
    }
    if changed.is_empty() {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "nothing_to_update",
            "send at least one of url, events, enabled, include_pii, description",
        ));
    }
    let webhooks = state.storage.webhooks();
    // Another organization's id, and the owner rule, are refused before a proof is spent.
    let current = webhooks
        .get_org_hook(org_id, id)
        .await?
        .ok_or_else(not_found)?;
    if !owner
        && current.include_pii
        && (req.url.is_some() || (!current.enabled && req.enabled == Some(true)))
    {
        return Err(owner_required());
    }
    spend_proof(&state, &headers, user_id, &claims, org_id).await?;
    let updated = webhooks
        .update_org_hook(
            org_id,
            id,
            &WebhookUpdate {
                url: req.url,
                events,
                enabled: req.enabled,
                include_pii: req.include_pii,
                description: req.description,
            },
            owner,
        )
        .await?;
    let hook = match updated {
        UpdateOrgHook::Updated(h) => h,
        UpdateOrgHook::NotFound => return Err(not_found()),
        UpdateOrgHook::OwnerRequired => return Err(owner_required()),
    };
    audit(
        &state,
        &headers,
        user_id,
        audit_key::ORGANIZATION_WEBHOOK_UPDATED,
        org_id,
        id,
        json!({ "changed": changed }),
    )
    .await;
    Ok(Json(view(hook, CredentialAccess::Seat)))
}

/// DELETE /organizations/:org_id/webhooks/:id
pub async fn delete_webhook(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Path((org_id, id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    writer(&state, user_id, org_id).await?;
    let webhooks = state.storage.webhooks();
    webhooks
        .get_org_hook(org_id, id)
        .await?
        .ok_or_else(not_found)?;
    spend_proof(&state, &headers, user_id, &claims, org_id).await?;
    if !webhooks.delete_org_hook(org_id, id).await? {
        return Err(not_found());
    }
    audit(
        &state,
        &headers,
        user_id,
        audit_key::ORGANIZATION_WEBHOOK_DELETED,
        org_id,
        id,
        json!({}),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// POST /organizations/:org_id/webhooks/:id/rotate-secret
pub async fn rotate_webhook_secret(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Path((org_id, id)): Path<(Uuid, Uuid)>,
) -> Result<Json<RotatedSecretResponse>, ApiError> {
    writer(&state, user_id, org_id).await?;
    let webhooks = state.storage.webhooks();
    webhooks
        .get_org_hook(org_id, id)
        .await?
        .ok_or_else(not_found)?;
    spend_proof(&state, &headers, user_id, &claims, org_id).await?;
    let secret = generate_secret();
    if !webhooks.rotate_org_secret(org_id, id, &secret).await? {
        return Err(not_found());
    }
    audit(
        &state,
        &headers,
        user_id,
        audit_key::ORGANIZATION_WEBHOOK_SECRET_ROTATED,
        org_id,
        id,
        json!({}),
    )
    .await;
    Ok(Json(RotatedSecretResponse { id, secret }))
}

fn not_usable(hook: &treato_storage::webhooks::Webhook) -> Option<ApiError> {
    if hook.suspended_at.is_some() {
        Some(coded(
            StatusCode::CONFLICT,
            "webhook_suspended",
            "This webhook is suspended. Ask your administrator to lift the suspension.",
        ))
    } else if !hook.enabled {
        Some(coded(
            StatusCode::CONFLICT,
            "webhook_disabled",
            "This webhook is turned off.",
        ))
    } else {
        None
    }
}

/// POST /organizations/:org_id/webhooks/:id/test
pub async fn test_webhook(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Path((org_id, id)): Path<(Uuid, Uuid)>,
) -> Result<Json<TestResponse>, ApiError> {
    writer(&state, user_id, org_id).await?;
    let webhooks = state.storage.webhooks();
    let hook = webhooks
        .get_org_hook(org_id, id)
        .await?
        .ok_or_else(not_found)?;
    if let Some(refusal) = not_usable(&hook) {
        return Err(refusal);
    }
    take_budget(&state, org_id).await?;
    spend_proof(&state, &headers, user_id, &claims, org_id).await?;
    let delivery_id = webhooks
        .enqueue_org_test(org_id, id)
        .await?
        .ok_or_else(not_found)?;
    // Attempted now through the same path as the worker; a failure keeps the retry schedule.
    let delivery = state
        .webhook_service
        .deliver_now(&state.storage, id, delivery_id)
        .await?
        .ok_or_else(ApiError::internal)?;
    audit(
        &state,
        &headers,
        user_id,
        audit_key::ORGANIZATION_WEBHOOK_TESTED,
        org_id,
        id,
        json!({ "delivery_id": delivery_id, "status": delivery.status }),
    )
    .await;
    Ok(Json(TestResponse {
        status: delivery.status.clone(),
        delivery,
    }))
}

/// GET /organizations/:org_id/webhooks/:id/deliveries
pub async fn get_webhook_deliveries(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path((org_id, id)): Path<(Uuid, Uuid)>,
    Query(query): Query<DeliveriesQuery>,
) -> Result<Json<DeliveriesResponse>, ApiError> {
    reader(&state, user_id, org_id).await?;
    let page = state
        .storage
        .webhooks()
        .list_org_deliveries(
            org_id,
            id,
            query.cursor.as_deref().filter(|c| !c.is_empty()),
            query.limit.unwrap_or(0),
        )
        .await?
        .ok_or_else(not_found)?;
    Ok(Json(DeliveriesResponse {
        deliveries: page.deliveries,
        next_cursor: page.next_cursor,
    }))
}

/// POST /organizations/:org_id/webhooks/:id/deliveries/:delivery_id/replay
pub async fn replay_webhook_delivery(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Path((org_id, id, delivery_id)): Path<(Uuid, Uuid, Uuid)>,
) -> Result<(StatusCode, Json<ReplayResponse>), ApiError> {
    writer(&state, user_id, org_id).await?;
    let webhooks = state.storage.webhooks();
    let hook = webhooks
        .get_org_hook(org_id, id)
        .await?
        .ok_or_else(not_found)?;
    if hook.suspended_at.is_some() {
        return Err(not_usable(&hook).unwrap_or_else(not_found));
    }
    take_budget(&state, org_id).await?;
    spend_proof(&state, &headers, user_id, &claims, org_id).await?;
    let new_id = match webhooks
        .replay_org_delivery(org_id, id, delivery_id)
        .await?
    {
        ReplayOrgDelivery::Queued(new_id) => new_id,
        ReplayOrgDelivery::NotFound => {
            return Err(coded(
                StatusCode::NOT_FOUND,
                "delivery_not_found",
                "Delivery not found",
            ))
        }
        ReplayOrgDelivery::AuditGone => {
            return Err(coded(
                StatusCode::GONE,
                "event_no_longer_available",
                "The event behind this delivery is no longer kept, so it cannot be sent again",
            ))
        }
    };
    audit(
        &state,
        &headers,
        user_id,
        audit_key::ORGANIZATION_WEBHOOK_REPLAYED,
        org_id,
        id,
        json!({ "delivery_id": new_id, "replay_of": delivery_id }),
    )
    .await;
    Ok((
        StatusCode::ACCEPTED,
        Json(ReplayResponse {
            delivery_id: new_id,
            replay_of: delivery_id,
            status: "pending",
        }),
    ))
}
