//! Webhook administration (hooks v2, migration 028). All routes are under `/admin` and need an
//! admin bearer.
//!
//! - `POST   /admin/webhooks`: create `{url, events?, include_pii?, enabled?, description?,
//!   secret?}`. `events` are wire names from the catalogue (`lullaby_common::webhook::HookEvent`);
//!   empty or absent means every event. The signing secret is generated (`whsec_...`) unless
//!   the caller supplies one, and is returned in this response only.
//! - `GET    /admin/webhooks`, `GET /admin/webhooks/:id`: subscriptions, never with a secret.
//! - `PATCH  /admin/webhooks/:id` (`PUT` is an alias): change `url`, `events`, `enabled`,
//!   `include_pii`, `description`; only the fields sent change.
//! - `DELETE /admin/webhooks/:id`: also deletes its deliveries.
//! - `POST   /admin/webhooks/:id/rotate-secret`: new secret, returned once. Deliveries that are
//!   already queued are signed with it when next attempted.
//! - `POST   /admin/webhooks/:id/test`: delivers a `Test` event now and returns the delivery.
//! - `GET    /admin/webhooks/:id/deliveries?cursor=&limit=`: newest first, keyset-paginated.
//! - `POST   /admin/webhooks/:id/deliveries/:delivery_id/replay`: queues a copy of a delivery
//!   (new id, `replay_of` set); the worker sends it within seconds.
//!
//! Every change is recorded as an audit event (`Webhook.*`); the URL is not put in it, since
//! it can carry a token.

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use lullaby_common::audit::{key, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::webhook::HookEvent;
use lullaby_core::webhook::{generate_secret, mask_webhook_url, validate_webhook_url_in};
use lullaby_storage::webhooks::{NewWebhook, Webhook, WebhookDelivery, WebhookUpdate};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::ApiError;
use crate::AppState;

/// Shortest secret an admin may choose for themselves.
const MIN_SECRET_LEN: usize = 16;
const MAX_SECRET_LEN: usize = 256;
const MAX_DESCRIPTION_LEN: usize = 200;

#[derive(Debug, Deserialize)]
pub struct CreateWebhookRequest {
    pub url: String,
    /// Wire names; empty or absent means every event.
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default)]
    pub include_pii: bool,
    pub enabled: Option<bool>,
    pub description: Option<String>,
    /// Optional; a `whsec_...` secret is generated when absent.
    pub secret: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateWebhookRequest {
    /// Only for an organization's webhook: `true` suspends it (sticky: its organization cannot
    /// clear it), `false` lifts the suspension and resets its failure count. The one thing a
    /// platform administrator changes on an organization's webhook.
    pub suspended: Option<bool>,
    pub url: Option<String>,
    pub events: Option<Vec<String>>,
    pub enabled: Option<bool>,
    pub include_pii: Option<bool>,
    pub description: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CreatedWebhookResponse {
    #[serde(flatten)]
    pub webhook: Webhook,
    /// Shown once; it cannot be read again.
    pub secret: String,
}

#[derive(Debug, Serialize)]
pub struct RotatedSecretResponse {
    pub id: Uuid,
    /// Shown once; it cannot be read again.
    pub secret: String,
}

#[derive(Debug, Serialize)]
pub struct TestResponse {
    /// The delivery's status after the attempt: `delivered`, `pending` (will retry) or `failed`.
    pub status: String,
    pub delivery: WebhookDelivery,
}

#[derive(Debug, Serialize)]
pub struct ReplayResponse {
    pub delivery_id: Uuid,
    pub replay_of: Uuid,
    pub status: &'static str,
}

#[derive(Debug, Default, Deserialize)]
pub struct DeliveriesQuery {
    pub cursor: Option<String>,
    /// Default 50, at most 200.
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct DeliveriesResponse {
    pub deliveries: Vec<WebhookDelivery>,
    pub next_cursor: Option<String>,
}

/// A subscription as a reader sees it. The address can carry a token in its path or query, so
/// a role below Admin gets `scheme://host` and `url_masked: true`.
#[derive(Debug, Serialize)]
pub struct WebhookView {
    #[serde(flatten)]
    pub webhook: Webhook,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url_masked: Option<bool>,
    /// The owning organization's name, on the console list only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization_name: Option<String>,
}

impl WebhookView {
    pub(super) fn new(mut webhook: Webhook, may_see_url: bool) -> Self {
        if may_see_url {
            return Self {
                webhook,
                url_masked: None,
                organization_name: None,
            };
        }
        webhook.url = mask_webhook_url(&webhook.url);
        Self {
            webhook,
            url_masked: Some(true),
            organization_name: None,
        }
    }
}

/// Whether the caller may read whole webhook addresses: Admin and Owner may, Support and
/// Read-only may not.
async fn may_read_webhook_urls(state: &AppState, admin: Uuid) -> Result<bool, ApiError> {
    let caller = super::admin_users::acting_admin(state, admin).await?;
    Ok(caller
        .console_role()
        .is_some_and(|role| role >= lullaby_common::ConsoleRole::Admin))
}

fn not_found() -> ApiError {
    ApiError::not_found("webhook_not_found", "Webhook not found")
}

/// An organization's webhook is the organization's: a platform administrator lists, suspends,
/// lifts and deletes it, and changes, tests, replays or reads the secret of nothing else.
fn org_hook_is_read_only() -> ApiError {
    ApiError::coded(
        StatusCode::FORBIDDEN,
        "org_webhook_read_only",
        "This webhook belongs to an organization. You can suspend, lift or delete it, not change it",
    )
}

/// The webhook, or `404`.
async fn existing(state: &AppState, id: Uuid) -> Result<Webhook, ApiError> {
    state
        .storage
        .webhooks()
        .get_hook(id)
        .await?
        .ok_or_else(not_found)
}

/// As [`existing`], and `403` when it is an organization's.
async fn existing_platform_hook(state: &AppState, id: Uuid) -> Result<Webhook, ApiError> {
    let hook = existing(state, id).await?;
    if hook.organization_id.is_some() {
        return Err(org_hook_is_read_only());
    }
    Ok(hook)
}

/// Wire names to catalogue events, in order, without duplicates.
fn parse_events(names: &[String]) -> Result<Vec<HookEvent>, ApiError> {
    let mut events = Vec::with_capacity(names.len());
    for name in names {
        let event = HookEvent::parse(name).ok_or_else(|| {
            ApiError::bad_request(
                "unknown_hook_event",
                "events must be names from the hook event catalogue",
            )
        })?;
        if !events.contains(&event) {
            events.push(event);
        }
    }
    Ok(events)
}

/// Production refuses a URL that names this machine (the sender refuses it too).
fn check_url(state: &AppState, url: &str) -> Result<(), ApiError> {
    validate_webhook_url_in(url, !state.config.deployment.is_production())
        .map_err(|why| ApiError::bad_request("invalid_webhook_url", why))
}

fn check_description(description: Option<&str>) -> Result<(), ApiError> {
    match description {
        Some(d) if d.chars().count() > MAX_DESCRIPTION_LEN => Err(ApiError::bad_request(
            "invalid_description",
            "description is too long",
        )),
        _ => Ok(()),
    }
}

/// Record an admin's change to a subscription. A failed audit write is logged, not fatal
/// (the change already happened).
async fn audit_change(
    state: &AppState,
    headers: &HeaderMap,
    admin: Uuid,
    audit_key: &str,
    webhook_id: Uuid,
    organization_id: Option<Uuid>,
    metadata: serde_json::Value,
) {
    let mut event = AuditEvent::new(audit_key)
        .actor(AuditActor::admin(admin))
        .target(AuditTarget::new("webhook", webhook_id))
        .metadata(metadata);
    // An action on an organization's webhook names the organization, so its own audit shows it.
    if let Some(org) = organization_id {
        event = event.org(org);
    }
    let event = super::console_audit::with_request(event, headers);
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(error = %e, key = audit_key, "Failed to audit webhook change");
    }
}

/// POST /admin/webhooks
pub async fn create_webhook(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    Json(req): Json<CreateWebhookRequest>,
) -> Result<(StatusCode, Json<CreatedWebhookResponse>), ApiError> {
    check_url(&state, &req.url)?;
    check_description(req.description.as_deref())?;
    let events = parse_events(&req.events)?;
    let secret = match req.secret {
        Some(s) if (MIN_SECRET_LEN..=MAX_SECRET_LEN).contains(&s.len()) => s,
        Some(_) => {
            return Err(ApiError::bad_request(
                "invalid_webhook_secret",
                "secret must be 16 to 256 characters; omit it to have one generated",
            ))
        }
        None => generate_secret(),
    };

    let id = Uuid::new_v4();
    let webhook = state
        .storage
        .webhooks()
        .create_hook(&NewWebhook {
            id,
            url: &req.url,
            secret: &secret,
            events: &events,
            include_pii: req.include_pii,
            enabled: req.enabled.unwrap_or(true),
            description: req.description.as_deref(),
            created_by: admin,
        })
        .await?;
    audit_change(
        &state,
        &headers,
        admin,
        key::WEBHOOK_CREATED,
        id,
        None,
        serde_json::json!({
            "events": webhook.events,
            "include_pii": webhook.include_pii,
            "enabled": webhook.enabled,
        }),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(CreatedWebhookResponse { webhook, secret }),
    ))
}

/// One entry of the event catalogue.
#[derive(Debug, Serialize)]
pub struct HookEventInfo {
    /// Wire name, what subscriptions store and deliveries carry.
    pub event: &'static str,
    pub description: &'static str,
}

/// GET /admin/webhooks/events: the closed event catalogue, in catalogue order. The synthetic
/// `Test` event is not part of it.
pub async fn list_webhook_events(Extension(_admin): Extension<Uuid>) -> Json<Vec<HookEventInfo>> {
    Json(
        HookEvent::ALL
            .iter()
            .map(|e| HookEventInfo {
                event: e.as_str(),
                description: e.describe(),
            })
            .collect(),
    )
}

/// GET /admin/webhooks
pub async fn list_webhooks(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
) -> Result<Json<Vec<WebhookView>>, ApiError> {
    let may_see_url = may_read_webhook_urls(&state, admin).await?;
    let hooks = state.storage.webhooks().list_hooks().await?;
    let mut org_ids: Vec<Uuid> = hooks.iter().filter_map(|h| h.organization_id).collect();
    org_ids.sort_unstable();
    org_ids.dedup();
    let names = state.storage.organizations().names(&org_ids).await?;
    Ok(Json(
        hooks
            .into_iter()
            // The address of an organization's webhook is the organization's to read.
            .map(|hook| {
                let see = may_see_url && hook.organization_id.is_none();
                let name = hook.organization_id.and_then(|id| names.get(&id).cloned());
                let mut view = WebhookView::new(hook, see);
                view.organization_name = name;
                view
            })
            .collect(),
    ))
}

/// GET /admin/webhooks/:id
pub async fn get_webhook(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    Path(id): Path<Uuid>,
) -> Result<Json<WebhookView>, ApiError> {
    let may_see_url = may_read_webhook_urls(&state, admin).await?;
    state
        .storage
        .webhooks()
        .get_hook(id)
        .await?
        .map(|hook| {
            let see = may_see_url && hook.organization_id.is_none();
            Json(WebhookView::new(hook, see))
        })
        .ok_or_else(not_found)
}

/// PATCH /admin/webhooks/:id
pub async fn update_webhook(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    step_up: super::console_guard::StepUp,
    Json(req): Json<UpdateWebhookRequest>,
) -> Result<Json<Webhook>, ApiError> {
    let hook = existing(&state, id).await?;
    if let Some(organization_id) = hook.organization_id {
        return suspend_or_lift(
            &state,
            &admin,
            &headers,
            step_up,
            hook,
            organization_id,
            &req,
        )
        .await;
    }
    if req.suspended.is_some() {
        return Err(ApiError::coded(
            StatusCode::BAD_REQUEST,
            "not_an_organization_webhook",
            "suspended is for an organization's webhook; turn a platform webhook off with enabled",
        ));
    }
    // A new destination, or personal data added to the payload, is as good as a new webhook.
    if req.url.is_some() || req.include_pii == Some(true) {
        step_up
            .require(&state, super::console_guard::ConsolePurpose::WebhookChange)
            .await?;
    }
    if let Some(url) = &req.url {
        check_url(&state, url)?;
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
        return Err(ApiError::bad_request(
            "nothing_to_update",
            "send at least one of url, events, enabled, include_pii, description",
        ));
    }
    let webhook = state
        .storage
        .webhooks()
        .update_hook(
            id,
            &WebhookUpdate {
                url: req.url,
                events,
                enabled: req.enabled,
                include_pii: req.include_pii,
                description: req.description,
            },
        )
        .await?
        .ok_or_else(not_found)?;
    audit_change(
        &state,
        &headers,
        admin,
        key::WEBHOOK_UPDATED,
        id,
        None,
        serde_json::json!({ "changed": changed }),
    )
    .await;
    Ok(Json(webhook))
}

/// A platform administrator's one change to an organization's webhook: suspend it, or lift the
/// suspension. Suspending is protective and needs no proof; lifting sends to a destination again
/// and needs one (`console_webhook_change`). Anything else in the body is refused.
async fn suspend_or_lift(
    state: &AppState,
    admin: &Uuid,
    headers: &HeaderMap,
    step_up: super::console_guard::StepUp,
    hook: Webhook,
    organization_id: Uuid,
    req: &UpdateWebhookRequest,
) -> Result<Json<Webhook>, ApiError> {
    if req.url.is_some()
        || req.events.is_some()
        || req.enabled.is_some()
        || req.include_pii.is_some()
        || req.description.is_some()
    {
        return Err(org_hook_is_read_only());
    }
    let Some(suspend) = req.suspended else {
        return Err(ApiError::coded(
            StatusCode::BAD_REQUEST,
            "nothing_to_update",
            "send suspended: true or false",
        ));
    };
    let webhooks = state.storage.webhooks();
    let updated = if suspend {
        webhooks
            .suspend_org_hook(hook.id, &admin.to_string())
            .await?
    } else {
        step_up
            .require(state, super::console_guard::ConsolePurpose::WebhookChange)
            .await?;
        webhooks.unsuspend_org_hook(hook.id).await?
    };
    let webhook = updated.ok_or_else(not_found)?;
    audit_change(
        state,
        headers,
        *admin,
        key::WEBHOOK_UPDATED,
        hook.id,
        Some(organization_id),
        serde_json::json!({ "changed": ["suspended"], "suspended": suspend }),
    )
    .await;
    Ok(Json(webhook))
}

/// DELETE /admin/webhooks/:id
pub async fn delete_webhook(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let organization_id = existing(&state, id).await?.organization_id;
    if !state.storage.webhooks().delete(id).await? {
        return Err(not_found());
    }
    audit_change(
        &state,
        &headers,
        admin,
        key::WEBHOOK_DELETED,
        id,
        organization_id,
        serde_json::json!({}),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// POST /admin/webhooks/:id/rotate-secret
pub async fn rotate_webhook_secret(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<RotatedSecretResponse>, ApiError> {
    existing_platform_hook(&state, id).await?;
    let secret = generate_secret();
    if !state.storage.webhooks().rotate_secret(id, &secret).await? {
        return Err(not_found());
    }
    audit_change(
        &state,
        &headers,
        admin,
        key::WEBHOOK_SECRET_ROTATED,
        id,
        None,
        serde_json::json!({}),
    )
    .await;
    Ok(Json(RotatedSecretResponse { id, secret }))
}

/// POST /admin/webhooks/:id/test
pub async fn test_webhook(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<TestResponse>, ApiError> {
    existing_platform_hook(&state, id).await?;
    let delivery_id = state
        .storage
        .webhooks()
        .enqueue_test(id)
        .await?
        .ok_or_else(not_found)?;
    // Attempted now, through the same path as the worker; a failure keeps the retry schedule.
    let delivery = state
        .webhook_service
        .deliver_now(&state.storage, id, delivery_id)
        .await?
        .ok_or_else(ApiError::internal)?;
    audit_change(
        &state,
        &headers,
        admin,
        key::WEBHOOK_TESTED,
        id,
        None,
        serde_json::json!({ "delivery_id": delivery_id, "status": delivery.status }),
    )
    .await;
    Ok(Json(TestResponse {
        status: delivery.status.clone(),
        delivery,
    }))
}

/// GET /admin/webhooks/:id/deliveries
pub async fn get_webhook_deliveries(
    State(state): State<AppState>,
    Extension(_admin): Extension<Uuid>,
    Path(id): Path<Uuid>,
    Query(query): Query<DeliveriesQuery>,
) -> Result<Json<DeliveriesResponse>, ApiError> {
    let webhooks = state.storage.webhooks();
    if webhooks.get_hook(id).await?.is_none() {
        return Err(not_found());
    }
    let page = webhooks
        .list_deliveries(
            id,
            query.cursor.as_deref().filter(|c| !c.is_empty()),
            query.limit.unwrap_or(0),
        )
        .await?;
    Ok(Json(DeliveriesResponse {
        deliveries: page.deliveries,
        next_cursor: page.next_cursor,
    }))
}

/// POST /admin/webhooks/:id/deliveries/:delivery_id/replay
pub async fn replay_webhook_delivery(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    Path((id, delivery_id)): Path<(Uuid, Uuid)>,
) -> Result<(StatusCode, Json<ReplayResponse>), ApiError> {
    existing_platform_hook(&state, id).await?;
    let new_id = state
        .storage
        .webhooks()
        .replay_delivery(id, delivery_id)
        .await?
        .ok_or_else(|| ApiError::not_found("delivery_not_found", "Delivery not found"))?;
    audit_change(
        &state,
        &headers,
        admin,
        key::WEBHOOK_DELIVERY_REPLAYED,
        id,
        None,
        serde_json::json!({ "delivery_id": new_id, "replay_of": delivery_id }),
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

#[cfg(test)]
mod tests {
    //! In-process tests with minted bearers and a local stub receiver. DB-backed tests return
    //! at once when `LULLABY_TEST_DATABASE_URL` is unset; the 401 test runs either way.
    //!
    //! The database is shared with other tests, so each test looks at its own webhook and at
    //! deliveries by `audit_id`, and every delivery pass is scoped to the test's webhook.

    use std::sync::atomic::{AtomicU16, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use axum::body::Bytes;
    use axum::extract::State as AxState;
    use axum::http::{HeaderMap, Method};
    use axum::routing::post;
    use axum::Router;
    use chrono::Utc;
    use lullaby_common::UserRole;
    use lullaby_core::webhook::{legacy_signature, verify_v1};
    use lullaby_storage::audit::AuditEventFilter;
    use serde_json::{json, Value};

    use super::*;
    use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
    use crate::test_support::{app_for, request, test_database_url, test_state};

    #[derive(Clone)]
    struct Received {
        headers: HeaderMap,
        body: Vec<u8>,
    }

    /// A local webhook receiver: records every request and answers `status` with `reply`.
    #[derive(Clone)]
    struct Stub {
        status: Arc<AtomicU16>,
        reply: Arc<Mutex<String>>,
        received: Arc<Mutex<Vec<Received>>>,
    }

    impl Stub {
        fn received(&self) -> Vec<Received> {
            self.received.lock().map(|r| r.clone()).unwrap_or_default()
        }

        fn set_status(&self, status: u16) {
            self.status.store(status, Ordering::SeqCst);
        }
    }

    async fn spawn_stub(status: u16, reply: &str) -> (String, Stub) {
        async fn hook(
            AxState(stub): AxState<Stub>,
            headers: HeaderMap,
            body: Bytes,
        ) -> (StatusCode, String) {
            if let Ok(mut r) = stub.received.lock() {
                r.push(Received {
                    headers,
                    body: body.to_vec(),
                });
            }
            let status = StatusCode::from_u16(stub.status.load(Ordering::SeqCst))
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            let reply = stub.reply.lock().map(|r| r.clone()).unwrap_or_default();
            (status, reply)
        }
        let stub = Stub {
            status: Arc::new(AtomicU16::new(status)),
            reply: Arc::new(Mutex::new(reply.to_string())),
            received: Arc::default(),
        };
        let app = Router::new()
            .route("/hook", post(hook))
            .with_state(stub.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}/hook"), stub)
    }

    fn header<'a>(r: &'a Received, name: &str) -> &'a str {
        r.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_else(|| panic!("missing header {name}"))
    }

    /// Assert the three Standard Webhooks headers carry a valid signature for `secret`, plus
    /// the deprecated ones, and return the parsed body.
    fn assert_signed(r: &Received, secret: &str, delivery_id: &str) -> Value {
        assert_eq!(header(r, "webhook-id"), delivery_id);
        let ts: i64 = header(r, "webhook-timestamp").parse().unwrap();
        assert!(
            (Utc::now().timestamp() - ts).abs() < 60,
            "timestamp is current"
        );
        let sig = header(r, "webhook-signature");
        assert!(sig.starts_with("v1,"), "{sig}");
        assert!(
            verify_v1(secret, delivery_id, ts, &r.body, sig),
            "bad signature"
        );
        assert!(!verify_v1(secret, "other-id", ts, &r.body, sig));
        // Deprecated headers, kept for one release.
        assert_eq!(
            header(r, "x-lullaby-signature"),
            legacy_signature(secret, &r.body).unwrap()
        );
        assert_eq!(header(r, "x-lullaby-delivery"), delivery_id);
        assert_eq!(header(r, "content-type"), "application/json");
        serde_json::from_slice(&r.body).unwrap()
    }

    async fn create_hook(
        app: &Router,
        token: &str,
        url: &str,
        extra: Value,
    ) -> (Uuid, String, Value) {
        let mut body = json!({"url": url, "description": "api-hooks-test"});
        if let (Some(b), Some(e)) = (body.as_object_mut(), extra.as_object()) {
            b.extend(e.clone());
        }
        let res = authed(app, Method::POST, "/admin/webhooks", token, Some(&body)).await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let v: Value = res.json();
        let id = v["id"].as_str().unwrap().parse().unwrap();
        let secret = v["secret"].as_str().unwrap().to_string();
        (id, secret, v)
    }

    async fn deliveries_for(app: &Router, token: &str, hook: Uuid, audit_id: Uuid) -> Vec<Value> {
        let res = authed(
            app,
            Method::GET,
            &format!("/admin/webhooks/{hook}/deliveries?limit=200"),
            token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        res.json()["deliveries"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| d["audit_id"] == audit_id.to_string())
            .cloned()
            .collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn every_webhook_route_needs_a_bearer() {
        // Runs without a database: each route answers 401 before touching storage.
        let app = app_for(test_state().await).await;
        let (id, delivery) = (Uuid::new_v4(), Uuid::new_v4());
        let routes = [
            (Method::POST, "/admin/webhooks".to_string()),
            (Method::GET, "/admin/webhooks".to_string()),
            (Method::GET, "/admin/webhooks/events".to_string()),
            (Method::GET, format!("/admin/webhooks/{id}")),
            (Method::PATCH, format!("/admin/webhooks/{id}")),
            (Method::PUT, format!("/admin/webhooks/{id}")),
            (Method::DELETE, format!("/admin/webhooks/{id}")),
            (Method::POST, format!("/admin/webhooks/{id}/rotate-secret")),
            (Method::POST, format!("/admin/webhooks/{id}/test")),
            (Method::GET, format!("/admin/webhooks/{id}/deliveries")),
            (
                Method::POST,
                format!("/admin/webhooks/{id}/deliveries/{delivery}/replay"),
            ),
            (Method::GET, "/admin/audit/export/v2".to_string()),
        ];
        for (method, uri) in routes {
            let res = request(&app, method.clone(), &uri).await;
            assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{method} {uri}");
            let res = authed(&app, method.clone(), &uri, "not-a-jwt", None).await;
            assert_eq!(
                res.status,
                StatusCode::UNAUTHORIZED,
                "{method} {uri} bad token"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn event_catalogue_is_served_to_admins_only() {
        // DB-backed for the 200 and 403 (a real user row); the 401 is covered above without one.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (plain, plain_token) = user_with_token(&state, UserRole::User).await;
        let (admin, token) = user_with_token(&state, UserRole::Admin).await;

        let res = authed(
            &app,
            Method::GET,
            "/admin/webhooks/events",
            &plain_token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());

        let res = authed(&app, Method::GET, "/admin/webhooks/events", &token, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body: Value = res.json();
        let items = body.as_array().expect("array");
        assert_eq!(items.len(), HookEvent::ALL.len());
        for (item, event) in items.iter().zip(HookEvent::ALL) {
            assert_eq!(item["event"], event.as_str());
            assert_eq!(item["description"], event.describe());
        }
        assert!(
            items
                .iter()
                .all(|i| i["event"] != lullaby_common::webhook::TEST_EVENT),
            "the synthetic Test event is not listed"
        );

        let _ = state.storage.users().delete(plain.id).await;
        let _ = state.storage.users().delete(admin.id).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn plain_accounts_get_403_and_bad_input_is_a_400() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (plain, plain_token) = user_with_token(&state, UserRole::User).await;
        let (admin, token) = user_with_token(&state, UserRole::Admin).await;
        let id = Uuid::new_v4();
        let delivery = Uuid::new_v4();

        for (method, uri) in [
            (Method::POST, "/admin/webhooks".to_string()),
            (Method::GET, "/admin/webhooks".to_string()),
            (Method::PATCH, format!("/admin/webhooks/{id}")),
            (Method::DELETE, format!("/admin/webhooks/{id}")),
            (Method::POST, format!("/admin/webhooks/{id}/rotate-secret")),
            (Method::POST, format!("/admin/webhooks/{id}/test")),
            (Method::GET, format!("/admin/webhooks/{id}/deliveries")),
            (
                Method::POST,
                format!("/admin/webhooks/{id}/deliveries/{delivery}/replay"),
            ),
            (Method::GET, "/admin/audit/export/v2".to_string()),
        ] {
            let body = json!({"url": "https://hooks.example.invalid/x"});
            let res = authed(&app, method.clone(), &uri, &plain_token, Some(&body)).await;
            assert_eq!(res.status, StatusCode::FORBIDDEN, "{method} {uri}");
        }

        // Validation: nothing is stored and the answer does not echo the input.
        for (body, what) in [
            (json!({"url": "http://hooks.example.com/x"}), "plain http"),
            (
                json!({"url": "https://u:p@hooks.example.com/x"}),
                "credentials",
            ),
            (
                json!({"url": "https://169.254.169.254/x"}),
                "metadata address",
            ),
            (json!({"url": "not a url"}), "garbage"),
            (
                json!({"url": "https://hooks.example.com/x", "events": ["user.created"]}),
                "old event name",
            ),
            (
                json!({"url": "https://hooks.example.com/x", "events": ["Test"]}),
                "Test is not subscribable",
            ),
            (
                json!({"url": "https://hooks.example.com/x", "secret": "short"}),
                "short secret",
            ),
        ] {
            let res = authed(&app, Method::POST, "/admin/webhooks", &token, Some(&body)).await;
            assert_eq!(
                res.status,
                StatusCode::BAD_REQUEST,
                "{what}: {}",
                res.text()
            );
            assert!(
                !res.text().contains("short") && !res.text().contains("u:p"),
                "{what}"
            );
        }

        for id in [plain.id, admin.id] {
            let _ = state.storage.users().delete(id).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admins_manage_subscriptions_and_every_change_is_audited() {
        // DB-backed. (A separate state: the admin rate limiter allows 30 requests a minute.)
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, token) = user_with_token(&state, UserRole::Admin).await;

        let (hook, secret, created) = create_hook(
            &app,
            &token,
            "https://hooks.example.invalid/lullaby?token=abc",
            json!({"events": ["User.Created", "User.Created", "PostSignIn"]}),
        )
        .await;
        assert!(secret.starts_with("whsec_"));
        assert_eq!(created["events"], json!(["User.Created", "PostSignIn"]));
        assert_eq!(created["include_pii"], false);
        assert_eq!(created["enabled"], true);

        // The secret is shown at creation and never again.
        let uri = format!("/admin/webhooks/{hook}");
        let listed = authed(&app, Method::GET, "/admin/webhooks", &token, None).await;
        assert_eq!(listed.status, StatusCode::OK);
        assert!(listed
            .json()
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w["id"] == hook.to_string()));
        let one = authed(&app, Method::GET, &uri, &token, None).await;
        assert_eq!(one.status, StatusCode::OK);
        for text in [listed.text(), one.text()] {
            assert!(
                !text.contains(&secret) && !text.contains("\"secret\""),
                "{text}"
            );
        }

        // Update: only the fields sent change; PUT is an alias.
        let res = authed(&app, Method::PATCH, &uri, &token, Some(&json!({}))).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);
        let res = authed(
            &app,
            Method::PATCH,
            &uri,
            &token,
            Some(&json!({"enabled": false, "events": ["User.Deleted"], "url": "http://127.0.0.1:9/hook"})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let v: Value = res.json();
        assert_eq!(v["enabled"], false);
        assert_eq!(v["events"], json!(["User.Deleted"]));
        assert_eq!(v["url"], "http://127.0.0.1:9/hook");
        assert_eq!(v["include_pii"], false);
        assert!(!res.text().contains(&secret));
        let res = authed(
            &app,
            Method::PUT,
            &uri,
            &token,
            Some(&json!({"enabled": true, "include_pii": true})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK);
        assert_eq!(res.json()["enabled"], true);
        assert_eq!(res.json()["include_pii"], true);
        let res = authed(
            &app,
            Method::PATCH,
            &uri,
            &token,
            Some(&json!({"events": ["nope"]})),
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);
        let unknown = format!("/admin/webhooks/{}", Uuid::new_v4());
        let res = authed(
            &app,
            Method::PATCH,
            &unknown,
            &token,
            Some(&json!({"enabled": true})),
        )
        .await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);

        // Rotate: a new secret, once.
        let res = authed(
            &app,
            Method::POST,
            &format!("{uri}/rotate-secret"),
            &token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let rotated = res.json()["secret"].as_str().unwrap().to_string();
        assert!(rotated.starts_with("whsec_") && rotated != secret);
        let after = authed(&app, Method::GET, &uri, &token, None).await.text();
        assert!(!after.contains(&rotated) && !after.contains(&secret));
        let res = authed(
            &app,
            Method::POST,
            &format!("{unknown}/rotate-secret"),
            &token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);

        // Delete.
        let res = authed(&app, Method::DELETE, &uri, &token, None).await;
        assert_eq!(res.status, StatusCode::NO_CONTENT);
        for (method, u) in [
            (Method::DELETE, uri.clone()),
            (Method::GET, uri.clone()),
            (Method::GET, format!("{uri}/deliveries")),
            (Method::POST, format!("{uri}/test")),
        ] {
            let res = authed(&app, method.clone(), &u, &token, None).await;
            assert_eq!(res.status, StatusCode::NOT_FOUND, "{method} {u}");
        }

        // Every change was audited, without the URL or a secret.
        let events = state
            .storage
            .audit()
            .list_events(&AuditEventFilter {
                target_id: Some(hook.to_string()),
                ..Default::default()
            })
            .await
            .unwrap()
            .events;
        let keys: std::collections::HashSet<&str> = events.iter().map(|e| e.key.as_str()).collect();
        for k in [
            "Webhook.Created",
            "Webhook.Updated",
            "Webhook.Secret.Rotated",
            "Webhook.Deleted",
        ] {
            assert!(keys.contains(k), "{k} missing from {keys:?}");
        }
        let text = serde_json::to_string(&events).unwrap();
        assert!(!text.contains("token=abc") && !text.contains(&secret) && !text.contains(&rotated));
        assert!(events
            .iter()
            .all(|e| e.actor.as_ref().map(|a| a.id.as_str()) == Some(&admin.id.to_string())));

        let _ = state.storage.users().delete(admin.id).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_delivery_reaches_the_receiver_with_a_valid_signature() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, token) = user_with_token(&state, UserRole::Admin).await;
        let (url, stub) = spawn_stub(200, "ok").await;
        let (hook, secret, _) = create_hook(
            &app,
            &token,
            &url,
            json!({"events": ["Message.RateLimited"]}),
        )
        .await;

        let res = authed(
            &app,
            Method::POST,
            &format!("/admin/webhooks/{hook}/test"),
            &token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let v: Value = res.json();
        assert_eq!(v["status"], "delivered");
        assert_eq!(v["delivery"]["attempts"], 1);
        assert_eq!(v["delivery"]["status_code"], 200);
        assert_eq!(v["delivery"]["response_body"], "ok");
        let delivery_id = v["delivery"]["id"].as_str().unwrap().to_string();

        let got = stub.received();
        assert_eq!(got.len(), 1);
        let body = assert_signed(&got[0], &secret, &delivery_id);
        assert_eq!(body["event"], "Test");
        assert_eq!(header(&got[0], "x-lullaby-event"), "Test");
        assert!(body["audit_id"].is_null());

        // After a rotation the same request is signed with the new secret only.
        let res = authed(
            &app,
            Method::POST,
            &format!("/admin/webhooks/{hook}/rotate-secret"),
            &token,
            None,
        )
        .await;
        let new_secret = res.json()["secret"].as_str().unwrap().to_string();
        let res = authed(
            &app,
            Method::POST,
            &format!("/admin/webhooks/{hook}/test"),
            &token,
            None,
        )
        .await;
        let second_id = res.json()["delivery"]["id"].as_str().unwrap().to_string();
        let got = stub.received();
        assert_eq!(got.len(), 2);
        assert_signed(&got[1], &new_secret, &second_id);
        let ts: i64 = header(&got[1], "webhook-timestamp").parse().unwrap();
        assert!(!verify_v1(
            &secret,
            &second_id,
            ts,
            &got[1].body,
            header(&got[1], "webhook-signature")
        ));

        // A hook can be tested while disabled.
        let uri = format!("/admin/webhooks/{hook}");
        authed(
            &app,
            Method::PATCH,
            &uri,
            &token,
            Some(&json!({"enabled": false})),
        )
        .await;
        let res = authed(&app, Method::POST, &format!("{uri}/test"), &token, None).await;
        assert_eq!(res.json()["status"], "delivered");

        let _ = authed(&app, Method::DELETE, &uri, &token, None).await;
        let _ = state.storage.users().delete(admin.id).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn audit_events_reach_the_receiver_through_the_worker_without_personal_data() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, token) = user_with_token(&state, UserRole::Admin).await;
        let (url, stub) = spawn_stub(200, "").await;
        let (hook, secret, _) =
            create_hook(&app, &token, &url, json!({"events": ["User.Created"]})).await;

        let subject = Uuid::new_v4();
        let event = |k: &str| {
            lullaby_common::audit::AuditEvent::new(k)
                .actor(AuditActor::admin(admin.id).named("Dr Asha Rao"))
                .target(AuditTarget::new("user", subject).named("Ravi Kumar"))
                .context_from(Some("203.0.113.9"), Some("Mozilla/5.0"), Some("req-1"))
                .details("registered ravi@example.invalid")
                .metadata(json!({"email": "ravi@example.invalid", "plan": "free"}))
        };
        let wanted = event(key::USER_CREATED);
        let unwanted = event(key::USER_DELETED);
        state.storage.audit().record_event(&wanted).await.unwrap();
        state.storage.audit().record_event(&unwanted).await.unwrap();
        assert_eq!(deliveries_for(&app, &token, hook, wanted.id).await.len(), 1);
        assert!(deliveries_for(&app, &token, hook, unwanted.id)
            .await
            .is_empty());

        // The worker, scoped to this webhook, delivers it and stops on shutdown.
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let worker = Arc::clone(&state.webhook_service).spawn_worker_for(
            Arc::clone(&state.storage),
            stopped,
            Some(hook),
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        let found = loop {
            let mine: Vec<Received> = stub
                .received()
                .into_iter()
                .filter(|r| {
                    serde_json::from_slice::<Value>(&r.body)
                        .map(|b| b["audit_id"] == wanted.id.to_string())
                        .unwrap_or(false)
                })
                .collect();
            if let Some(r) = mine.into_iter().next() {
                break r;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the worker did not deliver in time"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        let d = deliveries_for(&app, &token, hook, wanted.id)
            .await
            .remove(0);
        let body = assert_signed(&found, &secret, d["id"].as_str().unwrap());
        assert_eq!(body["event"], "User.Created");
        assert_eq!(body["actor"]["id"], admin.id.to_string());
        assert_eq!(body["targets"][0]["id"], subject.to_string());
        assert_eq!(body["request_id"], "req-1");
        assert_eq!(body["metadata"], json!({"plan": "free"}));
        let text = String::from_utf8_lossy(&found.body).to_string();
        for leak in [
            "Asha",
            "Ravi",
            "ravi@",
            "203.0.113.9",
            "Mozilla",
            "registered",
        ] {
            assert!(!text.contains(leak), "payload leaks {leak}: {text}");
        }
        let d = deliveries_for(&app, &token, hook, wanted.id)
            .await
            .remove(0);
        assert_eq!(d["status"], "delivered");
        let all_unwanted = stub.received().into_iter().any(|r| {
            serde_json::from_slice::<Value>(&r.body)
                .map(|b| b["audit_id"] == unwanted.id.to_string())
                .unwrap_or(false)
        });
        assert!(!all_unwanted, "unsubscribed events are not sent");

        // include_pii turns names, metadata and context on.
        let uri = format!("/admin/webhooks/{hook}");
        authed(
            &app,
            Method::PATCH,
            &uri,
            &token,
            Some(&json!({"include_pii": true})),
        )
        .await;
        let with_pii = event(key::USER_CREATED);
        state.storage.audit().record_event(&with_pii).await.unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        let pii_body = loop {
            let found = stub.received().into_iter().find_map(|r| {
                serde_json::from_slice::<Value>(&r.body)
                    .ok()
                    .filter(|b| b["audit_id"] == with_pii.id.to_string())
            });
            if let Some(b) = found {
                break b;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the worker did not deliver in time"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        assert_eq!(pii_body["actor"]["name"], "Dr Asha Rao");
        assert_eq!(pii_body["metadata"]["email"], "ravi@example.invalid");
        assert_eq!(pii_body["context"]["ip"], "203.0.113.9");
        assert!(
            !pii_body.to_string().contains("registered"),
            "raw text never leaves"
        );

        let _ = stop.send(true);
        tokio::time::timeout(Duration::from_secs(10), worker)
            .await
            .expect("worker stops on shutdown")
            .unwrap();

        let _ = authed(&app, Method::DELETE, &uri, &token, None).await;
        let _ = state.storage.users().delete(admin.id).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_failing_receiver_is_retried_later_and_a_replay_goes_out_at_once() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, token) = user_with_token(&state, UserRole::Admin).await;
        let (url, stub) = spawn_stub(500, &"boom".repeat(2000)).await;
        // Subscribed to an event nothing emits yet, so other tests' audit rows cannot queue
        // deliveries on it and the counts below are exact.
        let (hook, secret, _) = create_hook(
            &app,
            &token,
            &url,
            json!({"events": ["Message.RateLimited"]}),
        )
        .await;
        let uri = format!("/admin/webhooks/{hook}");

        let before = Utc::now();
        let res = authed(&app, Method::POST, &format!("{uri}/test"), &token, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let v: Value = res.json();
        assert_eq!(
            v["status"], "pending",
            "failed attempts stay pending until retries run out"
        );
        let d = &v["delivery"];
        assert_eq!(d["attempts"], 1);
        assert_eq!(d["status_code"], 500);
        assert_eq!(d["response_body"].as_str().unwrap().len(), 1024);
        assert_eq!(d["last_error"], "receiver answered 500");
        let next: chrono::DateTime<Utc> = d["next_attempt_at"].as_str().unwrap().parse().unwrap();
        let wait = (next - before).num_seconds();
        assert!(
            (46..=74).contains(&wait),
            "first retry is about a minute away, got {wait}s"
        );
        let original = d["id"].as_str().unwrap().to_string();
        assert_eq!(stub.received().len(), 1);
        assert_signed(&stub.received()[0], &secret, &original);

        // The retry is not due, so a worker pass does nothing.
        let n = state
            .webhook_service
            .deliver_due(&state.storage, 10, Some(hook))
            .await
            .unwrap();
        assert_eq!(n, 0);
        assert_eq!(stub.received().len(), 1);

        // Replay: a new delivery, sent with its own webhook-id.
        let bad = format!("{uri}/deliveries/{}/replay", Uuid::new_v4());
        let res = authed(&app, Method::POST, &bad, &token, None).await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);
        let res = authed(
            &app,
            Method::POST,
            &format!("{uri}/deliveries/{original}/replay"),
            &token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::ACCEPTED, "{}", res.text());
        let replay_id = res.json()["delivery_id"].as_str().unwrap().to_string();
        assert_ne!(replay_id, original);
        assert_eq!(res.json()["replay_of"], original);
        stub.set_status(200);
        let n = state
            .webhook_service
            .deliver_due(&state.storage, 10, Some(hook))
            .await
            .unwrap();
        assert_eq!(n, 1, "only the replay is due");
        let got = stub.received();
        assert_eq!(got.len(), 2);
        let body = assert_signed(&got[1], &secret, &replay_id);
        assert_eq!(body["event"], "Test");

        // Deliveries, newest first, keyset-paginated.
        let res = authed(
            &app,
            Method::GET,
            &format!("{uri}/deliveries?limit=1"),
            &token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK);
        let page: Value = res.json();
        assert_eq!(page["deliveries"].as_array().unwrap().len(), 1);
        assert_eq!(page["deliveries"][0]["id"], replay_id);
        assert_eq!(page["deliveries"][0]["status"], "delivered");
        assert_eq!(page["deliveries"][0]["replay_of"], original);
        let cursor = page["next_cursor"].as_str().unwrap();
        let res = authed(
            &app,
            Method::GET,
            &format!("{uri}/deliveries?limit=1&cursor={cursor}"),
            &token,
            None,
        )
        .await;
        let page: Value = res.json();
        assert_eq!(page["deliveries"][0]["id"], original);
        assert_eq!(page["deliveries"][0]["status"], "pending");
        assert!(page["next_cursor"].is_null());
        let res = authed(
            &app,
            Method::GET,
            &format!("{uri}/deliveries?cursor=garbage"),
            &token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);
        assert!(!res.text().contains("garbage"));
        // Neither the secret nor the payload is in the delivery list.
        let text = authed(
            &app,
            Method::GET,
            &format!("{uri}/deliveries"),
            &token,
            None,
        )
        .await
        .text();
        assert!(!text.contains(&secret) && !text.contains("\"payload\""));

        let _ = authed(&app, Method::DELETE, &uri, &token, None).await;
        let _ = state.storage.users().delete(admin.id).await;
    }
}
