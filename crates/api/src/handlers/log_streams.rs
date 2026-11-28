//! Log-stream console routes. All under `/admin`
//! (`admin_middleware`, the browser session). Reading needs the console Admin role; every write,
//! `test` included, needs Owner and a step-up proof (`console_log_stream_change`): a stream
//! sends the audit log, which names people, to a third party.
//!
//! - `GET    /admin/log-streams`: every stream's state, never its secret.
//! - `POST   /admin/log-streams` `{kind, name, endpoint, secret?, settings?, key_prefixes?}`: a
//!   Datadog stream names a site from the allowlist and brings an API key, a Splunk stream a URL
//!   and a HEC token, an HTTPS stream a URL and no key: Lullaby makes the HMAC key (webhook
//!   secret format) and shows it once, in this answer. The stream starts at the audit head.
//! - `PATCH  /admin/log-streams/:id`: name, endpoint, secret (not for HTTPS), `rotate_secret`
//!   (HTTPS only, shown once), settings, key prefixes, `status` (`active` or `disabled`). A new
//!   endpoint needs a new secret (a rotation for HTTPS) in the same request, so the saved key
//!   never goes to an address it was not given for (`secret_required_for_new_endpoint`).
//! - `DELETE /admin/log-streams/:id`.
//! - `POST   /admin/log-streams/:id/test`: sends one marked event (`LogStream.Test`, never stored)
//!   through the same sink and says whether the receiver took it. Not a delivery: the checkpoint
//!   and the failure count do not move.
//!
//! A URL is checked when it is saved (`net_guard::validate_stream_url`: https only, no
//! credentials, no private or reserved address) and again at every send, where the guarded client
//! also filters what the name resolves to. The secret is sealed and never returned. The console
//! sees the URL without its query (a token may ride in it); the audit events
//! (`LogStream.Created`, `.Updated`, `.Deleted`) name the changed fields, never values.

use axum::{
    extract::{rejection::JsonRejection, Path, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use chrono::{DateTime, Utc};
use lullaby_common::audit::{
    key as audit_key, AuditActor, AuditEvent, AuditTarget, StoredAuditEvent,
};
use lullaby_core::log_stream::{SinkTarget, DATADOG_SITES};
use lullaby_core::net_guard::validate_stream_url;
use lullaby_core::webhook::generate_secret;
use lullaby_storage::log_streams::{LogStream, NewLogStream, UpdateLogStream};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use super::console_audit;
use crate::error::{ApiError, ErrorCode};
use crate::AppState;

/// The longest key or token a stream may hold.
const MAX_SECRET_CHARS: usize = 512;
/// The longest `index` or `sourcetype`.
const MAX_SETTING_CHARS: usize = 100;
/// How long the `test` route waits for a receiver.
const TEST_DEADLINE: std::time::Duration = std::time::Duration::from_secs(15);

fn invalid(code: ErrorCode, message: &str) -> ApiError {
    ApiError::from_code(code, message)
}

fn not_found() -> ApiError {
    ApiError::from_code(ErrorCode::LogStreamNotFound, "Log stream not found")
}

/// One stream as the console sees it: no secret, and an endpoint without its query.
#[derive(Debug, Serialize)]
pub struct StreamView {
    pub id: Uuid,
    pub kind: String,
    pub name: String,
    /// The Datadog site, or the URL without query and fragment.
    pub endpoint: String,
    /// The saved URL carries a query (a token may ride in it); it is not shown.
    pub endpoint_has_query: bool,
    pub settings: Value,
    pub key_prefixes: Vec<String>,
    /// `active`, `failing` or `disabled`.
    pub status: String,
    /// Where the stream is in the audit log: it has sent everything up to this time.
    pub cursor_timestamp: DateTime<Utc>,
    pub next_attempt_at: DateTime<Utc>,
    pub consecutive_failures: i32,
    pub last_success_at: Option<DateTime<Utc>>,
    /// A fixed-form reason (`HTTP 500`, `timed out`), never a URL or a secret.
    pub last_error: Option<String>,
    pub created_by: Uuid,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// The endpoint as shown: scheme, host, port and path, no query, no fragment.
fn display_endpoint(kind: &str, endpoint: &str) -> (String, bool) {
    if kind == "datadog" {
        return (endpoint.to_string(), false);
    }
    // Stored values are validated on write; one that is not a URL shows nothing of itself.
    lullaby_core::net_guard::without_query(endpoint).unwrap_or_default()
}

impl StreamView {
    fn of(stream: &LogStream) -> Self {
        let (endpoint, endpoint_has_query) = display_endpoint(&stream.kind, &stream.endpoint);
        Self {
            id: stream.id,
            kind: stream.kind.clone(),
            name: stream.name.clone(),
            endpoint,
            endpoint_has_query,
            settings: stream.settings.clone(),
            key_prefixes: stream.key_prefixes.clone(),
            status: stream.status.clone(),
            cursor_timestamp: stream.cursor_timestamp,
            next_attempt_at: stream.next_attempt_at,
            consecutive_failures: stream.consecutive_failures,
            last_success_at: stream.last_success_at,
            last_error: stream.last_error.clone(),
            created_by: stream.created_by,
            created_at: stream.created_at,
            updated_at: stream.updated_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ListResponse {
    pub streams: Vec<StreamView>,
}

/// GET /admin/log-streams
pub async fn list_log_streams(
    State(state): State<AppState>,
    Extension(_admin): Extension<Uuid>,
) -> Result<Json<ListResponse>, ApiError> {
    let streams = state.storage.log_streams().list().await?;
    Ok(Json(ListResponse {
        streams: streams.iter().map(StreamView::of).collect(),
    }))
}

/// A stream's answer to a write. `secret` is present only when Lullaby just made an HTTPS
/// stream's key: it is shown this once.
#[derive(Debug, Serialize)]
pub struct WriteResponse {
    pub stream: StreamView,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateBody {
    pub kind: String,
    pub name: String,
    pub endpoint: String,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub settings: Option<Value>,
    #[serde(default)]
    pub key_prefixes: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchBody {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default)]
    pub rotate_secret: Option<bool>,
    #[serde(default)]
    pub settings: Option<Value>,
    #[serde(default)]
    pub key_prefixes: Option<Vec<String>>,
    #[serde(default)]
    pub status: Option<String>,
}

fn json_body<T>(body: Result<Json<T>, JsonRejection>) -> Result<T, ApiError> {
    body.map(|Json(b)| b)
        .map_err(|_| invalid(ErrorCode::InvalidRequest, "The request body is not valid"))
}

/// The endpoint must be a site from the allowlist (Datadog) or a safe URL.
fn check_endpoint(kind: &str, endpoint: &str) -> Result<(), ApiError> {
    if kind == "datadog" {
        if DATADOG_SITES.contains(&endpoint) {
            Ok(())
        } else {
            Err(invalid(
                ErrorCode::InvalidEndpoint,
                "endpoint must be one of the Datadog sites",
            ))
        }
    } else {
        validate_stream_url(endpoint).map_err(|why| invalid(ErrorCode::InvalidEndpoint, why))
    }
}

/// Splunk takes `index` and `sourcetype`; the other kinds take no settings.
fn check_settings(kind: &str, settings: &Value) -> Result<(), ApiError> {
    let object = settings
        .as_object()
        .ok_or_else(|| invalid(ErrorCode::InvalidSettings, "settings must be an object"))?;
    if kind != "splunk_hec" {
        return if object.is_empty() {
            Ok(())
        } else {
            Err(invalid(
                ErrorCode::InvalidSettings,
                "this kind takes no settings",
            ))
        };
    }
    for (name, value) in object {
        if name != "index" && name != "sourcetype" {
            return Err(invalid(
                ErrorCode::InvalidSettings,
                "settings are index and sourcetype",
            ));
        }
        let text = value
            .as_str()
            .filter(|t| !t.is_empty() && t.chars().count() <= MAX_SETTING_CHARS)
            .filter(|t| {
                t.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ':' | '.' | '-'))
            });
        if text.is_none() {
            return Err(invalid(
                ErrorCode::InvalidSettings,
                "index and sourcetype are 1 to 100 letters, digits, and _ : . -",
            ));
        }
    }
    Ok(())
}

/// A key or token that goes into a header: visible ASCII, 1 to 512 characters.
fn check_secret(secret: &str) -> Result<(), ApiError> {
    if secret.is_empty()
        || secret.chars().count() > MAX_SECRET_CHARS
        || !secret.chars().all(|c| c.is_ascii_graphic())
    {
        return Err(invalid(
            ErrorCode::InvalidSecret,
            "The key is 1 to 512 visible characters",
        ));
    }
    Ok(())
}

fn store_error(e: lullaby_common::Error) -> ApiError {
    match e {
        lullaby_common::Error::Validation(message) => invalid(ErrorCode::InvalidRequest, &message),
        other => ApiError::from(other),
    }
}

fn event(key: &str, admin: Uuid, id: Uuid, metadata: Value) -> AuditEvent {
    AuditEvent::new(key)
        .actor(AuditActor::admin(admin))
        .target(AuditTarget::new("log_stream", id))
        .metadata(metadata)
}

async fn audit(state: &AppState, headers: &HeaderMap, event: AuditEvent) {
    console_audit::record(state, console_audit::with_request(event, headers)).await;
}

/// POST /admin/log-streams
pub async fn create_log_stream(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    body: Result<Json<CreateBody>, JsonRejection>,
) -> Result<(StatusCode, Json<WriteResponse>), ApiError> {
    let body = json_body(body)?;
    check_endpoint(&body.kind, &body.endpoint)?;
    let settings = body.settings.unwrap_or_else(|| json!({}));
    check_settings(&body.kind, &settings)?;
    // An HTTPS stream's key is the HMAC key that Lullaby makes; the other two kinds need the
    // receiver's own key.
    let (secret, shown_once) = match (body.kind.as_str(), body.secret) {
        ("https", None) => (generate_secret(), true),
        ("https", Some(_)) => {
            return Err(invalid(
                ErrorCode::InvalidSecret,
                "An HTTPS stream's key is made by Lullaby; do not send one",
            ))
        }
        ("datadog" | "splunk_hec", Some(secret)) => {
            check_secret(&secret)?;
            (secret, false)
        }
        ("datadog" | "splunk_hec", None) => {
            return Err(invalid(
                ErrorCode::InvalidSecret,
                "This kind needs a key or token",
            ))
        }
        // An unknown kind is refused by the store's validation below, after the checks above.
        (_, secret) => (secret.unwrap_or_default(), false),
    };
    let key_prefixes = body.key_prefixes.unwrap_or_default();
    let stream = state
        .storage
        .log_streams()
        .create(&NewLogStream {
            id: Uuid::new_v4(),
            kind: &body.kind,
            name: &body.name,
            endpoint: &body.endpoint,
            secret: &secret,
            settings,
            key_prefixes: &key_prefixes,
            created_by: admin,
        })
        .await
        .map_err(store_error)?;
    audit(
        &state,
        &headers,
        event(
            audit_key::LOG_STREAM_CREATED,
            admin,
            stream.id,
            json!({ "kind": stream.kind, "name": stream.name }),
        ),
    )
    .await;
    tracing::info!(user_id = %admin, stream_id = %stream.id, kind = %stream.kind, "Log stream created");
    Ok((
        StatusCode::CREATED,
        Json(WriteResponse {
            stream: StreamView::of(&stream),
            secret: shown_once.then_some(secret),
        }),
    ))
}

/// PATCH /admin/log-streams/:id
pub async fn update_log_stream(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    body: Result<Json<PatchBody>, JsonRejection>,
) -> Result<Json<WriteResponse>, ApiError> {
    let body = json_body(body)?;
    let store = state.storage.log_streams();
    let current = store.get(id).await?.ok_or_else(not_found)?;
    let kind = current.kind.as_str();

    if let Some(endpoint) = &body.endpoint {
        check_endpoint(kind, endpoint)?;
    }
    if let Some(settings) = &body.settings {
        check_settings(kind, settings)?;
    }
    // The key: the receiver's own for Datadog and Splunk; for HTTPS only a new one made here.
    let rotate = body.rotate_secret == Some(true);
    let (new_secret, shown_once) = match (kind, body.secret.as_deref(), rotate) {
        (_, Some(_), true) => {
            return Err(invalid(
                ErrorCode::InvalidSecret,
                "Send a key or rotate_secret, not both",
            ))
        }
        ("https", Some(_), _) => {
            return Err(invalid(
                ErrorCode::InvalidSecret,
                "An HTTPS stream's key is made by Lullaby; use rotate_secret",
            ))
        }
        ("https", None, true) => (Some(generate_secret()), true),
        (_, None, true) => {
            return Err(invalid(
                ErrorCode::InvalidSecret,
                "rotate_secret is for HTTPS streams",
            ))
        }
        (_, Some(secret), false) => {
            check_secret(secret)?;
            (Some(secret.to_string()), false)
        }
        (_, None, false) => (None, false),
    };
    if let Some(status) = body.status.as_deref() {
        if status != "active" && status != "disabled" {
            return Err(invalid(
                ErrorCode::InvalidStatus,
                "status is active or disabled",
            ));
        }
    }
    // The saved key would go to the new host, so a stream that moves needs a key of its own:
    // the receiver's new key for Datadog and Splunk, a rotation for HTTPS.
    if body
        .endpoint
        .as_deref()
        .is_some_and(|e| e.trim() != current.endpoint)
        && new_secret.is_none()
    {
        return Err(invalid(
            ErrorCode::SecretRequiredForNewEndpoint,
            if kind == "https" {
                "Changing the endpoint needs rotate_secret: the saved key is not sent to a new address"
            } else {
                "Changing the endpoint needs a new secret: the saved key is not sent to a new address"
            },
        ));
    }

    // What actually changes, by field name.
    let mut changed: Vec<&str> = Vec::new();
    let differs = |new: &Option<String>, old: &str| new.as_deref().is_some_and(|n| n.trim() != old);
    if differs(&body.name, &current.name) {
        changed.push("name");
    }
    if differs(&body.endpoint, &current.endpoint) {
        changed.push("endpoint");
    }
    if new_secret.is_some() {
        changed.push("secret");
    }
    if body
        .settings
        .as_ref()
        .is_some_and(|s| *s != current.settings)
    {
        changed.push("settings");
    }
    if body
        .key_prefixes
        .as_ref()
        .is_some_and(|p| *p != current.key_prefixes)
    {
        changed.push("key_prefixes");
    }
    if body.status.as_deref().is_some_and(|s| s != current.status) {
        changed.push("status");
    }
    if changed.is_empty() {
        return Ok(Json(WriteResponse {
            stream: StreamView::of(&current),
            secret: None,
        }));
    }

    let stream = store
        .update(
            id,
            &UpdateLogStream {
                name: body.name.as_deref(),
                endpoint: body.endpoint.as_deref(),
                secret: new_secret.as_deref(),
                settings: body.settings.clone(),
                key_prefixes: body.key_prefixes.as_deref(),
                status: body.status.as_deref(),
            },
        )
        .await
        .map_err(store_error)?
        .ok_or_else(not_found)?;
    audit(
        &state,
        &headers,
        event(
            audit_key::LOG_STREAM_UPDATED,
            admin,
            id,
            json!({ "changed": changed }),
        ),
    )
    .await;
    tracing::info!(user_id = %admin, stream_id = %id, "Log stream updated");
    Ok(Json(WriteResponse {
        stream: StreamView::of(&stream),
        secret: if shown_once { new_secret } else { None },
    }))
}

/// DELETE /admin/log-streams/:id
pub async fn delete_log_stream(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let store = state.storage.log_streams();
    let current = store.get(id).await?.ok_or_else(not_found)?;
    if !store.delete(id).await? {
        return Err(not_found());
    }
    audit(
        &state,
        &headers,
        event(
            audit_key::LOG_STREAM_DELETED,
            admin,
            id,
            json!({ "kind": current.kind, "name": current.name }),
        ),
    )
    .await;
    tracing::info!(user_id = %admin, stream_id = %id, "Log stream deleted");
    Ok(StatusCode::NO_CONTENT)
}

/// POST /admin/log-streams/:id/test
pub async fn test_log_stream(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let opened = state
        .storage
        .log_streams()
        .get_with_secret(id)
        .await?
        .ok_or_else(not_found)?;
    let target = SinkTarget {
        stream_id: id,
        kind: opened.stream.kind.clone(),
        endpoint: opened.stream.endpoint.clone(),
        secret: opened.secret.clone(),
        settings: opened.stream.settings.clone(),
    };
    // One marked event that is never written to the audit log: it names the stream and the
    // administrator who asked, and says it is a test.
    let now = Utc::now();
    let sample = StoredAuditEvent {
        id: Uuid::new_v4(),
        key: "LogStream.Test".to_string(),
        timestamp: now,
        user_id: admin,
        action: "log_stream_test".to_string(),
        actor: Some(AuditActor::admin(admin)),
        targets: vec![AuditTarget::new("log_stream", id)],
        context: Default::default(),
        organization_id: None,
        result: Some("success".to_string()),
        error: None,
        metadata: Some(json!({ "test": true })),
        details: None,
        hash: None,
        prev_hash: None,
    };
    let outcome = match tokio::time::timeout(
        TEST_DEADLINE,
        state.log_stream_sink.send(&target, &[sample]),
    )
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("timed out".to_string()),
    };
    audit(
        &state,
        &headers,
        event(
            audit_key::LOG_STREAM_UPDATED,
            admin,
            id,
            json!({ "action": "test", "ok": outcome.is_ok(), "changed": [] }),
        ),
    )
    .await;
    Ok(Json(match outcome {
        Ok(()) => json!({ "ok": true }),
        Err(error) => json!({ "ok": false, "error": error }),
    }))
}
