//! The event feed (Wave 4, E2b; design Item 4, "Feed routes"): the audit events after a position,
//! oldest first, as the bodies a webhook gets, on `AuditStore::events_after`.
//!
//! One shared reader, two mounts: `GET /internal/events` (a machine client, scope `events:read`, every
//! hook event, optionally one organization) and `GET /developer/v1/events` (an organization's
//! credential, scope `events:read`, only that organization, only the five `Organization.*` hook
//! events). The organization is filtered in SQL, never after the read.
//!
//! Query: `after` (a `next_cursor`) or `range_start` (RFC 3339), not both; `events` (comma list
//! of hook wire names; the audit keys behind them are the SQL filter); `limit` (default 50, at
//! most 100). A cursor older than the audit retention floor is `410 cursor_expired` with
//! `oldest_available`. Each item is `{id, event, created_at, data}` where `data` is the webhook
//! payload without `include_pii`: no names, addresses or user agents, and ids that look like an
//! email or phone are already redacted. The ids that stay are pseudonymous user UUIDs (accepted
//! 30 Oct 2026, Q4).

use axum::{
    extract::{rejection::QueryRejection, Query, State},
    http::StatusCode,
    Extension, Json,
};
use chrono::{DateTime, SecondsFormat, Utc};
use lullaby_common::audit::{AuditEvent, AuditResult};
use lullaby_common::webhook::{HookEvent, WebhookPayload};
use lullaby_storage::audit::{decode_feed_cursor, EventsAfterFilter};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::error::ApiError;
use crate::middleware::DeveloperCaller;
use crate::AppState;

/// The events an organization's credential may read.
pub const ORGANIZATION_EVENTS: [HookEvent; 5] = [
    HookEvent::OrganizationCreated,
    HookEvent::OrganizationDataUpdated,
    HookEvent::OrganizationMembershipUpdated,
    HookEvent::OrganizationInvitationCreated,
    HookEvent::OrganizationInvitationAccepted,
];

#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct FeedQuery {
    /// A `next_cursor` from an earlier page. Not with `range_start`.
    after: Option<String>,
    /// RFC 3339 time to start from. Not with `after`.
    range_start: Option<String>,
    /// Comma list of event names.
    events: Option<String>,
    /// 1 to 100, default 50.
    limit: Option<String>,
    /// Only on the internal feed; the developer feed is always its credential's organization.
    organization_id: Option<String>,
}

/// One event of the feed: the body a webhook gets, in a wrapper.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)]
pub struct FeedItem {
    pub id: Uuid,
    /// The webhook event name, such as `organization.created`.
    pub event: String,
    /// RFC 3339.
    pub created_at: String,
    /// The webhook payload without personal data.
    pub data: serde_json::Value,
}

/// A page of the feed, oldest first.
#[derive(utoipa::ToSchema)]
#[allow(dead_code)]
pub struct FeedPage {
    /// Always `list`.
    pub object: String,
    pub data: Vec<FeedItem>,
    /// Send as `after` for the next page; absent when the feed is empty.
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

/// Whose feed this is.
enum Audience {
    /// A machine client: every hook event, an organization only when it asks for one.
    Platform,
    /// An organization's credential: its own organization and the five organization events.
    Organization(Uuid),
}

fn invalid(message: &str) -> ApiError {
    ApiError::coded(StatusCode::BAD_REQUEST, "invalid_request", message)
}

type Query_ = Result<Query<FeedQuery>, QueryRejection>;

/// GET /internal/events: every hook event, optionally one organization (a machine client's feed).
#[utoipa::path(
    get,
    path = "/internal/events",
    tag = "Internal",
    operation_id = "internal_events",
    params(FeedQuery),
    responses(
        (status = 200, description = "A page of events", body = FeedPage),
        (status = 400, description = "Bad query", body = crate::openapi::ApiErrorCoded),
        (status = 410, description = "The cursor is older than the audit log is kept (`cursor_expired`, with `oldest_available`)", body = crate::openapi::ApiErrorCoded),
        (status = 503, description = "Unavailable", body = crate::openapi::ApiErrorCoded),
        (status = 401, response = crate::openapi::EmptyRefusal),
        (status = 403, response = crate::openapi::EmptyRefusal),
        (status = 429, response = crate::openapi::EmptyRefusal)
    ),
    security(("bearer" = []))
)]
pub async fn internal_events(
    State(state): State<AppState>,
    query: Query_,
) -> Result<Json<serde_json::Value>, ApiError> {
    feed(&state, query, Audience::Platform).await
}

/// GET /developer/v1/events: the events of the credential's own organization.
#[utoipa::path(
    get,
    path = "/developer/v1/events",
    tag = "Developer",
    operation_id = "developer_events",
    params(FeedQuery),
    responses(
        (status = 200, description = "A page of events", body = FeedPage),
        (status = 400, description = "Bad query", body = crate::openapi::ApiErrorCoded),
        (status = 410, description = "The cursor is older than the audit log is kept (`cursor_expired`, with `oldest_available`)", body = crate::openapi::ApiErrorCoded),
        (status = 503, description = "Unavailable", body = crate::openapi::ApiErrorCoded),
        (status = 401, response = crate::openapi::EmptyRefusal),
        (status = 403, response = crate::openapi::EmptyRefusal),
        (status = 429, response = crate::openapi::EmptyRefusal)
    ),
    security(("bearer" = []))
)]
pub async fn developer_events(
    State(state): State<AppState>,
    Extension(caller): Extension<DeveloperCaller>,
    query: Query_,
) -> Result<Json<serde_json::Value>, ApiError> {
    feed(
        &state,
        query,
        Audience::Organization(caller.organization_id),
    )
    .await
}

async fn feed(
    state: &AppState,
    query: Query_,
    audience: Audience,
) -> Result<Json<serde_json::Value>, ApiError> {
    let Query(q) = query.map_err(|_| invalid("The query is not valid"))?;
    if q.after.is_some() && q.range_start.is_some() {
        return Err(invalid("Send after or range_start, not both"));
    }
    let cursor_position = match &q.after {
        Some(c) => Some(decode_feed_cursor(c).ok_or_else(|| invalid("after is not a cursor"))?),
        None => None,
    };
    let range_start = match &q.range_start {
        Some(t) => Some(
            DateTime::parse_from_rfc3339(t)
                .map_err(|_| invalid("range_start is not an RFC 3339 time"))?
                .with_timezone(&Utc),
        ),
        None => None,
    };
    let limit = match &q.limit {
        Some(l) => match l.parse::<usize>() {
            Ok(n) if n >= 1 => n.min(100),
            _ => return Err(invalid("limit is a number from 1 to 100")),
        },
        None => 50,
    };
    let asked_org = match &q.organization_id {
        Some(o) => Some(Uuid::parse_str(o).map_err(|_| invalid("organization_id is not an id"))?),
        None => None,
    };
    let organization_id = match &audience {
        Audience::Platform => asked_org,
        Audience::Organization(own) => {
            if asked_org.is_some_and(|o| o != *own) {
                return Err(invalid(
                    "organization_id is not this credential's organization",
                ));
            }
            Some(*own)
        }
    };

    // Which hook events: the ones named, inside what this audience may see.
    let allowed: Vec<HookEvent> = match &audience {
        Audience::Platform => HookEvent::ALL.to_vec(),
        Audience::Organization(_) => ORGANIZATION_EVENTS.to_vec(),
    };
    let selected: Vec<HookEvent> = match &q.events {
        None => allowed,
        Some(list) => {
            let mut picked: Vec<HookEvent> = Vec::new();
            for name in list.split(',') {
                let event = HookEvent::parse(name.trim())
                    .filter(|e| allowed.contains(e))
                    .ok_or_else(|| invalid("events names an event this feed does not carry"))?;
                if !picked.contains(&event) {
                    picked.push(event);
                }
            }
            picked
        }
    };
    let keys: Vec<String> = selected
        .iter()
        .flat_map(|e| e.audit_keys().iter().map(|k| k.to_string()))
        .collect();
    let error_ok_keys: Vec<String> = selected
        .iter()
        .filter(|e| e.fires_on_error())
        .flat_map(|e| e.audit_keys().iter().map(|k| k.to_string()))
        .collect();

    // A position older than the retention floor may have lost rows: tell the reader where to
    // restart rather than skip them silently.
    if let Some((at, _)) = cursor_position {
        let floor = state
            .storage
            .retention()
            .audit_floor(&state.config.retention, Utc::now())
            .await
            .map_err(|e| unavailable("retention floor", e))?;
        if let Some(floor) = floor.filter(|f| at < *f) {
            return Err(ApiError::coded(
                StatusCode::GONE,
                "cursor_expired",
                "The cursor is older than the audit log is kept; restart with range_start",
            )
            .with_field(
                "oldest_available",
                floor.to_rfc3339_opts(SecondsFormat::Micros, true),
            ));
        }
    }

    let page = state
        .storage
        .audit()
        .events_after(
            &EventsAfterFilter {
                keys,
                error_ok_keys,
                organization_id,
                cursor: q.after.clone(),
                range_start,
            },
            limit,
        )
        .await
        .map_err(|e| unavailable("event feed", e))?;

    let data: Vec<serde_json::Value> = page
        .events
        .iter()
        .filter_map(|stored| {
            let event = HookEvent::for_audit_key(&stored.key)?;
            let audit = AuditEvent {
                id: stored.id,
                key: stored.key.clone(),
                timestamp: stored.timestamp,
                actor: stored.actor.clone(),
                targets: stored.targets.clone(),
                context: stored.context.clone(),
                organization_id: stored.organization_id,
                result: stored.result.as_deref().and_then(AuditResult::parse),
                error: None,
                metadata: stored.metadata.clone(),
                user_id: None,
                action: None,
                details: None,
            };
            let payload = WebhookPayload::from_audit(event, &audit, stored.timestamp, false);
            Some(json!({
                "id": stored.id,
                "event": event.as_str(),
                "created_at": payload.created_at_rfc3339(),
                "data": payload,
            }))
        })
        .collect();
    Ok(Json(json!({
        "object": "list",
        "data": data,
        "next_cursor": page.next_cursor,
        "has_more": page.has_more,
    })))
}

fn unavailable(what: &str, e: impl std::fmt::Display) -> ApiError {
    tracing::error!(error = %e, step = what, "Event feed failed");
    ApiError::coded(
        StatusCode::SERVICE_UNAVAILABLE,
        "service_unavailable",
        "Temporarily unavailable",
    )
}
