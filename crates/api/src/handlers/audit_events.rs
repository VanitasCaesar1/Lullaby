//! Audit log v2 endpoints (migration 027, `docs/LOGTO_GAP.md` section 1 row `logs`):
//!
//! - `GET /admin/audit/events`: filtered, keyset-paginated events (admin).
//! - `GET /admin/audit/verify?from=&to=`: walk the hash chain and report the first break (admin).
//! - `GET /organizations/:org_id/audit`: the same events scoped to one organization, for a
//!   member holding `org:settings:write` on it (own or inherited from an ancestor) or a global
//!   admin.
//!
//! - `GET /admin/audit/export/v2?format=csv|json&...filters`: the same filters, one download of
//!   up to 10,000 events (`limit`), newest first, as CSV (header row) or JSON. When more match,
//!   the `next_cursor` (JSON body and `X-Next-Cursor` header) continues where the file ended.
//! - `GET /organizations/:org_id/audit/export`: the same download scoped to one organization,
//!   with the same authorization as the organization audit read.
//!
//! The export is built in memory (at most 10,000 rows) and sent in one response: the crate has
//! no stream dependency. CSV cells that start with `=`, `+`, `-`, `@`, tab or CR get a leading
//! apostrophe so a spreadsheet does not run them as formulas (user agents are attacker text).
//!
//! `/admin/audit`, `/admin/audit/export` and `/account/activity` are unchanged. Events can
//! carry IP addresses and user agents, so none of these routes is reachable by a plain
//! account holder; storage errors are redacted by `ApiError`.

use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::{DateTime, Utc};
use lullaby_common::audit::StoredAuditEvent;
use lullaby_storage::audit::{AuditEventFilter, ChainReport, MAX_EXPORT};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::organizations::require_member;
use crate::error::ApiError;
use crate::AppState;

/// The scope that lets an organization member read the organization's audit log.
const ORG_AUDIT_SCOPE: &str = "org:settings:write";

#[derive(Debug, Default, Deserialize)]
pub struct EventsQuery {
    /// Literal key prefix, e.g. `Organization.` or `Interaction.SignIn`.
    pub key_prefix: Option<String>,
    /// `configuration`: settings writes only (`audit::key::CONFIGURATION`). Anything else is a
    /// `400`.
    #[serde(rename = "type")]
    pub event_type: Option<String>,
    pub actor_id: Option<String>,
    pub target_id: Option<String>,
    /// Ignored on `/organizations/:org_id/audit`: the path decides.
    pub organization_id: Option<Uuid>,
    /// RFC 3339; `timestamp >= since`.
    pub since: Option<DateTime<Utc>>,
    /// RFC 3339; `timestamp < until`.
    pub until: Option<DateTime<Utc>>,
    /// The `next_cursor` of the previous page.
    pub cursor: Option<String>,
    /// Page size, default 50, at most 500.
    pub limit: Option<usize>,
}

impl EventsQuery {
    fn into_filter(self, organization_id: Option<Uuid>) -> AuditEventFilter {
        AuditEventFilter {
            key_prefix: self.key_prefix.filter(|s| !s.is_empty()),
            event_type: self.event_type.filter(|s| !s.is_empty()),
            actor_id: self.actor_id.filter(|s| !s.is_empty()),
            target_id: self.target_id.filter(|s| !s.is_empty()),
            organization_id,
            since: self.since,
            until: self.until,
            cursor: self.cursor.filter(|s| !s.is_empty()),
            limit: self.limit.unwrap_or(0),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct EventsResponse {
    pub events: Vec<StoredAuditEvent>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct VerifyQuery {
    /// RFC 3339; first timestamp to check (default: the beginning of the log).
    pub from: Option<DateTime<Utc>>,
    /// RFC 3339; exclusive end (default: the newest row).
    pub to: Option<DateTime<Utc>>,
}

/// GET /admin/audit/events
pub async fn list_audit_events(
    State(state): State<AppState>,
    Extension(_admin): Extension<Uuid>,
    Query(query): Query<EventsQuery>,
) -> Result<Json<EventsResponse>, ApiError> {
    let organization_id = query.organization_id;
    let page = state
        .storage
        .audit()
        .list_events(&query.into_filter(organization_id))
        .await?;
    Ok(Json(EventsResponse {
        events: page.events,
        next_cursor: page.next_cursor,
    }))
}

/// GET /admin/audit/verify?from=&to=
pub async fn verify_audit_chain(
    State(state): State<AppState>,
    Extension(_admin): Extension<Uuid>,
    Query(query): Query<VerifyQuery>,
) -> Result<Json<ChainReport>, ApiError> {
    let report = state
        .storage
        .audit()
        .verify_chain(query.from, query.to)
        .await?;
    if let Some(brk) = &report.first_break {
        tracing::error!(row_id = %brk.id, reason = %brk.reason, "Audit chain verification failed");
    }
    Ok(Json(report))
}

/// Who may read an organization's audit log (and export it): members holding
/// `org:settings:write` on it (own or inherited) and global admins. Runs before anything
/// touches the log, and a stranger cannot tell which organizations exist.
async fn authorize_organization_audit(
    state: &AppState,
    caller: Uuid,
    org_id: Uuid,
) -> Result<(), ApiError> {
    // Members (own or ancestor membership) and global admins pass this; the scope check follows.
    let access = require_member(state, caller, org_id).await?;
    if !access.is_admin && !access.scopes.iter().any(|s| s == ORG_AUDIT_SCOPE) {
        return Err(ApiError::forbidden(
            "insufficient_organization_scope",
            "You do not have permission to do that in this organization",
        ));
    }
    // After authorization, so a stranger cannot probe which organizations exist.
    state
        .storage
        .organizations()
        .get_organization(org_id)
        .await?
        .ok_or_else(|| ApiError::not_found("organization_not_found", "Organization not found"))?;
    Ok(())
}

/// GET /organizations/:org_id/audit
pub async fn list_organization_audit(
    State(state): State<AppState>,
    Extension(caller): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
    Query(query): Query<EventsQuery>,
) -> Result<Json<EventsResponse>, ApiError> {
    authorize_organization_audit(&state, caller, org_id).await?;
    let page = state
        .storage
        .audit()
        .list_events(&query.into_filter(Some(org_id)))
        .await?;
    Ok(Json(EventsResponse {
        events: page.events,
        next_cursor: page.next_cursor,
    }))
}

// ── Export ──────────────────────────────────────────────────────────────

#[derive(Debug, Default, Deserialize)]
pub struct ExportQuery {
    /// `csv` or `json` (default `json`).
    pub format: Option<String>,
    pub key_prefix: Option<String>,
    /// As on `/admin/audit/events`.
    #[serde(rename = "type")]
    pub event_type: Option<String>,
    pub actor_id: Option<String>,
    pub target_id: Option<String>,
    /// Ignored on `/organizations/:org_id/audit/export`: the path decides.
    pub organization_id: Option<Uuid>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    /// The `next_cursor` of the previous export.
    pub cursor: Option<String>,
    /// Rows in this export: default and maximum 10,000.
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExportFormat {
    Csv,
    Json,
}

impl ExportQuery {
    fn split(self) -> Result<(ExportFormat, EventsQuery), ApiError> {
        let format = match self.format.as_deref().filter(|f| !f.is_empty()) {
            None | Some("json") => ExportFormat::Json,
            Some("csv") => ExportFormat::Csv,
            Some(_) => {
                return Err(ApiError::bad_request(
                    "invalid_export_format",
                    "format must be csv or json",
                ))
            }
        };
        Ok((
            format,
            EventsQuery {
                key_prefix: self.key_prefix,
                event_type: self.event_type,
                actor_id: self.actor_id,
                target_id: self.target_id,
                organization_id: self.organization_id,
                since: self.since,
                until: self.until,
                cursor: self.cursor,
                limit: self.limit,
            },
        ))
    }
}

/// Columns of the CSV export, in order.
const CSV_COLUMNS: [&str; 19] = [
    "id",
    "timestamp",
    "key",
    "result",
    "actor_type",
    "actor_id",
    "actor_name",
    "targets",
    "organization_id",
    "user_id",
    "request_id",
    "client_id",
    "session_id",
    "ip",
    "user_agent",
    "error",
    "metadata",
    "hash",
    "prev_hash",
];

/// One CSV cell: quoted when it holds a comma, quote or line break, and defused when a
/// spreadsheet would read it as a formula.
fn csv_cell(value: &str) -> String {
    let defused;
    let value = if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        defused = format!("'{value}");
        defused.as_str()
    } else {
        value
    };
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

fn csv_row(event: &StoredAuditEvent) -> String {
    let json = |v: &serde_json::Value| v.to_string();
    let ctx = &event.context;
    let cells: [String; 19] = [
        event.id.to_string(),
        event
            .timestamp
            .to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
        event.key.clone(),
        event.result.clone().unwrap_or_default(),
        event
            .actor
            .as_ref()
            .map(|a| a.kind.as_str().to_string())
            .unwrap_or_default(),
        event
            .actor
            .as_ref()
            .map(|a| a.id.clone())
            .unwrap_or_default(),
        event
            .actor
            .as_ref()
            .and_then(|a| a.name.clone())
            .unwrap_or_default(),
        serde_json::to_value(&event.targets)
            .map(|v| json(&v))
            .unwrap_or_default(),
        event
            .organization_id
            .map(|o| o.to_string())
            .unwrap_or_default(),
        event.user_id.to_string(),
        ctx.request_id.clone().unwrap_or_default(),
        ctx.client_id.clone().unwrap_or_default(),
        ctx.session_id.clone().unwrap_or_default(),
        ctx.ip.clone().unwrap_or_default(),
        ctx.user_agent.clone().unwrap_or_default(),
        event.error.clone().unwrap_or_default(),
        event.metadata.as_ref().map(json).unwrap_or_default(),
        event.hash.clone().unwrap_or_default(),
        event.prev_hash.clone().unwrap_or_default(),
    ];
    let mut line = cells
        .iter()
        .map(|c| csv_cell(c))
        .collect::<Vec<_>>()
        .join(",");
    line.push('\n');
    line
}

/// The CSV document: the header row, then one line per event.
fn csv_document(events: &[StoredAuditEvent]) -> String {
    let mut out = CSV_COLUMNS.join(",");
    out.push('\n');
    for e in events {
        out.push_str(&csv_row(e));
    }
    out
}

/// Same format as the cursor `list_events` hands out: `<unix micros>_<uuid>` of the last row.
fn cursor_after(event: &StoredAuditEvent) -> String {
    format!("{}_{}", event.timestamp.timestamp_micros(), event.id)
}

async fn export_events(
    state: &AppState,
    format: ExportFormat,
    mut filter: AuditEventFilter,
) -> Result<Response, ApiError> {
    let wanted = if filter.limit == 0 {
        MAX_EXPORT
    } else {
        filter.limit.min(MAX_EXPORT)
    };
    filter.limit = wanted;
    let audit = state.storage.audit();
    let events = audit.export_events(&filter).await?;
    // A full file may or may not be the end: probe for one more row before offering a cursor.
    let next_cursor = match events.last() {
        Some(last) if events.len() >= wanted => {
            let cursor = cursor_after(last);
            let probe = AuditEventFilter {
                cursor: Some(cursor.clone()),
                limit: 1,
                ..filter
            };
            (!audit.list_events(&probe).await?.events.is_empty()).then_some(cursor)
        }
        _ => None,
    };

    let (content_type, filename, body) = match format {
        ExportFormat::Csv => (
            "text/csv; charset=utf-8",
            "audit-events.csv",
            csv_document(&events),
        ),
        ExportFormat::Json => (
            "application/json",
            "audit-events.json",
            serde_json::json!({
                "events": events,
                "count": events.len(),
                "next_cursor": next_cursor,
                "exported_at": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            })
            .to_string(),
        ),
    };
    let mut response = (StatusCode::OK, body).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
            .map_err(ApiError::internal_from)?,
    );
    if let Some(cursor) = next_cursor {
        headers.insert(
            "x-next-cursor",
            HeaderValue::from_str(&cursor).map_err(ApiError::internal_from)?,
        );
    }
    Ok(response)
}

/// GET /admin/audit/export/v2
pub async fn export_audit_events_v2(
    State(state): State<AppState>,
    Extension(_admin): Extension<Uuid>,
    Query(query): Query<ExportQuery>,
) -> Result<Response, ApiError> {
    let (format, events) = query.split()?;
    let organization_id = events.organization_id;
    export_events(&state, format, events.into_filter(organization_id)).await
}

/// GET /organizations/:org_id/audit/export
pub async fn export_organization_audit(
    State(state): State<AppState>,
    Extension(caller): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
    Query(query): Query<ExportQuery>,
) -> Result<Response, ApiError> {
    authorize_organization_audit(&state, caller, org_id).await?;
    let (format, events) = query.split()?;
    export_events(&state, format, events.into_filter(Some(org_id))).await
}

#[cfg(test)]
mod tests {
    //! In-process tests with minted bearers. DB-backed tests return at once when
    //! `LULLABY_TEST_DATABASE_URL` is unset; the 401 test runs either way.

    use axum::http::{Method, StatusCode};
    use lullaby_common::audit::{key, AuditActor, AuditEvent};
    use lullaby_common::{MemberRole, OrganizationMember, UserRole};
    use serde_json::{json, Value};

    use super::*;
    use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
    use crate::test_support::{app_for, request, test_database_url, test_state};

    #[tokio::test(flavor = "multi_thread")]
    async fn all_audit_routes_need_a_bearer() {
        // Runs without a database: each route answers 401 before touching storage.
        let app = app_for(test_state().await).await;
        let org = Uuid::new_v4();
        for uri in [
            "/admin/audit/events".to_string(),
            "/admin/audit/verify".to_string(),
            "/admin/audit/export/v2".to_string(),
            format!("/organizations/{org}/audit"),
            format!("/organizations/{org}/audit/export"),
        ] {
            let res = request(&app, Method::GET, &uri).await;
            assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{uri}");
            let res = authed(&app, Method::GET, &uri, "not-a-jwt", None).await;
            assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{uri} bad token");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_routes_refuse_plain_accounts_and_serve_admins() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (plain, plain_token) = user_with_token(&state, UserRole::User).await;
        let (admin, admin_token) = user_with_token(&state, UserRole::Admin).await;
        let started = Utc::now() - chrono::Duration::milliseconds(5);

        let actor = Uuid::new_v4();
        let mut ids = Vec::new();
        for k in [key::USER_CREATED, key::USER_SUSPENDED, key::USER_DELETED] {
            let e = AuditEvent::new(k).actor(AuditActor::user(actor));
            state.storage.audit().record_event(&e).await.unwrap();
            ids.push(e.id.to_string());
        }

        for uri in ["/admin/audit/events", "/admin/audit/verify"] {
            let res = authed(&app, Method::GET, uri, &plain_token, None).await;
            assert_eq!(res.status, StatusCode::FORBIDDEN, "{uri}");
        }

        // Page one of two, then the cursor, newest first.
        let uri = format!("/admin/audit/events?actor_id={actor}&limit=2");
        let res = authed(&app, Method::GET, &uri, &admin_token, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body: Value = res.json();
        let events = body["events"].as_array().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["id"], ids[2]);
        assert_eq!(events[0]["key"], "User.Deleted");
        assert_eq!(events[0]["actor"]["id"], actor.to_string());
        assert!(events[0]["hash"].as_str().is_some());
        let cursor = body["next_cursor"].as_str().unwrap().to_string();
        let uri = format!("/admin/audit/events?actor_id={actor}&limit=2&cursor={cursor}");
        let body: Value = authed(&app, Method::GET, &uri, &admin_token, None)
            .await
            .json();
        assert_eq!(body["events"].as_array().unwrap().len(), 1);
        assert_eq!(body["events"][0]["id"], ids[0]);
        assert!(body["next_cursor"].is_null());

        let uri = format!("/admin/audit/events?actor_id={actor}&key_prefix=User.Susp");
        let body: Value = authed(&app, Method::GET, &uri, &admin_token, None)
            .await
            .json();
        assert_eq!(body["events"].as_array().unwrap().len(), 1);

        // Bad input is a 400 that does not echo it.
        let res = authed(
            &app,
            Method::GET,
            "/admin/audit/events?key_prefix=x%27%20OR%201=1",
            &admin_token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);
        assert!(!res.text().contains("OR 1=1"));
        let res = authed(
            &app,
            Method::GET,
            "/admin/audit/events?cursor=garbage",
            &admin_token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);

        // The chain over this test's window verifies.
        let from = started.to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
        let res = authed(
            &app,
            Method::GET,
            &format!("/admin/audit/verify?from={from}"),
            &admin_token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let report: Value = res.json();
        assert_eq!(report["ok"], true, "{report}");
        assert!(report["checked"].as_u64().unwrap() >= 3);
        assert_eq!(report["first_break"], Value::Null);

        // Legacy endpoints keep their shape.
        let res = authed(&app, Method::GET, "/admin/audit", &admin_token, None).await;
        assert_eq!(res.status, StatusCode::OK);
        assert!(res.json()["logs"].is_array());
        let res = authed(&app, Method::GET, "/admin/audit/export", &admin_token, None).await;
        assert_eq!(res.status, StatusCode::OK);
        assert!(res.json()["audit_logs"].is_array());

        for id in [plain.id, admin.id] {
            let _ = state.storage.users().delete(id).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn organization_audit_needs_the_settings_scope_and_stays_in_its_organization() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (owner, owner_token) = user_with_token(&state, UserRole::User).await;
        let (member, member_token) = user_with_token(&state, UserRole::User).await;
        let (outsider, outsider_token) = user_with_token(&state, UserRole::User).await;
        let (admin, admin_token) = user_with_token(&state, UserRole::Admin).await;

        let mut orgs = Vec::new();
        for _ in 0..2 {
            let slug = format!("audit-{}", Uuid::new_v4().simple());
            let res = authed(
                &app,
                Method::POST,
                "/organizations",
                &owner_token,
                Some(&json!({"name": "Audit test", "slug": slug})),
            )
            .await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            let id: Uuid = res.json()["id"].as_str().unwrap().parse().unwrap();
            orgs.push(id);
        }
        let (org, other_org) = (orgs[0], orgs[1]);
        // A plain member: no roles, so no organization scopes.
        state
            .storage
            .organizations()
            .add_member(&OrganizationMember::new(org, member.id, MemberRole::Member))
            .await
            .unwrap();

        let mine = AuditEvent::new(key::ORGANIZATION_MEMBERSHIP_UPDATED)
            .actor(AuditActor::user(owner.id))
            .org(org);
        let theirs = AuditEvent::new(key::ORGANIZATION_MEMBERSHIP_UPDATED)
            .actor(AuditActor::user(owner.id))
            .org(other_org);
        for e in [&mine, &theirs] {
            state.storage.audit().record_event(e).await.unwrap();
        }

        let uri = format!("/organizations/{org}/audit");
        // Owner: 200, only this organization's events (the organization_id param cannot widen it).
        for uri in [
            uri.clone(),
            format!("{uri}?organization_id={other_org}&key_prefix=Organization.Membership"),
        ] {
            let res = authed(&app, Method::GET, &uri, &owner_token, None).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            let body: Value = res.json();
            let events = body["events"].as_array().unwrap();
            assert!(!events.is_empty());
            assert!(events
                .iter()
                .all(|e| e["organization_id"] == org.to_string()));
            assert!(events.iter().any(|e| e["id"] == mine.id.to_string()));
            assert!(events.iter().all(|e| e["id"] != theirs.id.to_string()));
        }
        // Global admin: 200. Unknown organization: 404 for the admin, 403 for everyone else.
        let res = authed(&app, Method::GET, &uri, &admin_token, None).await;
        assert_eq!(res.status, StatusCode::OK);
        let unknown = format!("/organizations/{}/audit", Uuid::new_v4());
        let res = authed(&app, Method::GET, &unknown, &admin_token, None).await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);
        let res = authed(&app, Method::GET, &unknown, &owner_token, None).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);
        // Member without the scope and outsider: 403.
        for token in [&member_token, &outsider_token] {
            let res = authed(&app, Method::GET, &uri, token, None).await;
            assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
        }
        // A member of one organization cannot read another organization's log.
        let res = authed(
            &app,
            Method::GET,
            &format!("/organizations/{other_org}/audit"),
            &member_token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);

        for id in orgs.iter().rev() {
            let _ = state.storage.organizations().delete_organization(*id).await;
        }
        for id in [owner.id, member.id, outsider.id, admin.id] {
            let _ = state.storage.users().delete(id).await;
        }
    }

    #[test]
    fn csv_cells_are_quoted_and_formulas_defused() {
        assert_eq!(csv_cell("plain"), "plain");
        assert_eq!(csv_cell(""), "");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_cell("two\nlines"), "\"two\nlines\"");
        for formula in ["=1+1", "+1", "-1", "@SUM(A1)", "\tx", "\rx"] {
            let cell = csv_cell(formula);
            assert!(
                cell.trim_matches('"').starts_with('\''),
                "{formula:?} -> {cell:?}"
            );
        }
        assert_eq!(
            csv_cell("2026-10-21T10:00:00.000000Z"),
            "2026-10-21T10:00:00.000000Z"
        );
    }

    #[test]
    fn export_query_validates_the_format() {
        for (f, ok) in [
            (None, true),
            (Some("csv"), true),
            (Some("json"), true),
            (Some(""), true),
            (Some("xml"), false),
            (Some("CSV"), false),
        ] {
            let q = ExportQuery {
                format: f.map(str::to_string),
                ..Default::default()
            };
            assert_eq!(q.split().is_ok(), ok, "{f:?}");
        }
    }

    /// Header row, then one line per event (no cell here holds a line break).
    fn csv_lines(res: &crate::test_support::TestResponse) -> Vec<String> {
        res.text().lines().map(str::to_string).collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_export_serves_csv_with_a_header_row_and_json_with_a_cursor() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (plain, plain_token) = user_with_token(&state, UserRole::User).await;
        let (admin, admin_token) = user_with_token(&state, UserRole::Admin).await;

        let actor = Uuid::new_v4();
        let mut ids = Vec::new();
        for (i, k) in [key::USER_CREATED, key::USER_SUSPENDED, key::USER_DELETED]
            .into_iter()
            .enumerate()
        {
            let ua = if i == 0 {
                "=HYPERLINK(\"http://evil.invalid\")"
            } else {
                "agent, v1"
            };
            let e = AuditEvent::new(k)
                .actor(AuditActor::user(actor))
                .context_from(Some("203.0.113.7"), Some(ua), Some("req-export"))
                .metadata(json!({"n": i}));
            state.storage.audit().record_event(&e).await.unwrap();
            ids.push(e.id.to_string());
        }

        let res = authed(
            &app,
            Method::GET,
            "/admin/audit/export/v2",
            &plain_token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);

        // CSV: header row, then newest first.
        let uri = format!("/admin/audit/export/v2?format=csv&actor_id={actor}");
        let res = authed(&app, Method::GET, &uri, &admin_token, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert!(res.content_type().starts_with("text/csv"));
        let disposition = res
            .headers
            .get("content-disposition")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(disposition.starts_with("attachment;") && disposition.contains(".csv"));
        assert!(res
            .headers
            .get("cache-control")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("no-store"));
        assert!(res.headers.get("x-next-cursor").is_none());
        let lines = csv_lines(&res);
        assert_eq!(lines[0], CSV_COLUMNS.join(","));
        assert_eq!(lines.len(), 4, "{lines:?}");
        assert!(lines[1].starts_with(&ids[2]) && lines[1].contains("User.Deleted"));
        assert!(lines[3].starts_with(&ids[0]) && lines[3].contains("User.Created"));
        assert!(
            lines[3].contains("'=HYPERLINK"),
            "formula defused: {}",
            lines[3]
        );
        assert!(
            lines[2].contains("\"agent, v1\""),
            "comma quoted: {}",
            lines[2]
        );
        assert!(lines[2].contains("203.0.113.7") && lines[2].contains("req-export"));

        // JSON, two at a time: the cursor continues where the file ended.
        let uri = format!("/admin/audit/export/v2?actor_id={actor}&limit=2");
        let res = authed(&app, Method::GET, &uri, &admin_token, None).await;
        assert_eq!(res.status, StatusCode::OK);
        assert!(res.content_type().starts_with("application/json"));
        let body: Value = res.json();
        assert_eq!(body["count"], 2);
        let events = body["events"].as_array().unwrap();
        assert_eq!(events[0]["id"], ids[2]);
        assert_eq!(events[1]["id"], ids[1]);
        let cursor = body["next_cursor"].as_str().unwrap().to_string();
        assert_eq!(
            res.headers.get("x-next-cursor").unwrap().to_str().unwrap(),
            cursor
        );
        assert!(body["exported_at"].is_string());
        // The same cursor format as `/admin/audit/events`.
        let page = state
            .storage
            .audit()
            .list_events(&AuditEventFilter {
                actor_id: Some(actor.to_string()),
                limit: 2,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(page.next_cursor.as_deref(), Some(cursor.as_str()));

        let uri = format!("/admin/audit/export/v2?actor_id={actor}&limit=2&cursor={cursor}");
        let body: Value = authed(&app, Method::GET, &uri, &admin_token, None)
            .await
            .json();
        assert_eq!(body["count"], 1);
        assert_eq!(body["events"][0]["id"], ids[0]);
        assert!(body["next_cursor"].is_null());

        // A file that ends exactly at the last row offers no cursor.
        let uri = format!("/admin/audit/export/v2?actor_id={actor}&limit=3");
        let body: Value = authed(&app, Method::GET, &uri, &admin_token, None)
            .await
            .json();
        assert_eq!(body["count"], 3);
        assert!(body["next_cursor"].is_null());
        // CSV carries the cursor in a header.
        let uri = format!("/admin/audit/export/v2?format=csv&actor_id={actor}&limit=1");
        let res = authed(&app, Method::GET, &uri, &admin_token, None).await;
        assert_eq!(csv_lines(&res).len(), 2);
        assert!(res.headers.get("x-next-cursor").is_some());

        // Filters apply, bad input is a 400 that does not echo it.
        let uri = format!("/admin/audit/export/v2?actor_id={actor}&key_prefix=User.Susp");
        let body: Value = authed(&app, Method::GET, &uri, &admin_token, None)
            .await
            .json();
        assert_eq!(body["count"], 1);
        for bad in ["format=xml", "key_prefix=x%27%20OR%201=1", "cursor=garbage"] {
            let res = authed(
                &app,
                Method::GET,
                &format!("/admin/audit/export/v2?{bad}"),
                &admin_token,
                None,
            )
            .await;
            assert_eq!(res.status, StatusCode::BAD_REQUEST, "{bad}");
            assert!(!res.text().contains("OR 1=1") && !res.text().contains("garbage"));
        }

        for id in [plain.id, admin.id] {
            let _ = state.storage.users().delete(id).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn organization_export_has_the_same_authorization_as_the_organization_read() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (owner, owner_token) = user_with_token(&state, UserRole::User).await;
        let (member, member_token) = user_with_token(&state, UserRole::User).await;
        let (outsider, outsider_token) = user_with_token(&state, UserRole::User).await;
        let (admin, admin_token) = user_with_token(&state, UserRole::Admin).await;

        let mut orgs = Vec::new();
        for _ in 0..2 {
            let slug = format!("export-{}", Uuid::new_v4().simple());
            let res = authed(
                &app,
                Method::POST,
                "/organizations",
                &owner_token,
                Some(&json!({"name": "Export test", "slug": slug})),
            )
            .await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            orgs.push(res.json()["id"].as_str().unwrap().parse::<Uuid>().unwrap());
        }
        let (org, other_org) = (orgs[0], orgs[1]);
        state
            .storage
            .organizations()
            .add_member(&OrganizationMember::new(org, member.id, MemberRole::Member))
            .await
            .unwrap();
        let mine = AuditEvent::new(key::ORGANIZATION_MEMBERSHIP_UPDATED)
            .actor(AuditActor::user(owner.id))
            .org(org);
        let theirs = AuditEvent::new(key::ORGANIZATION_MEMBERSHIP_UPDATED)
            .actor(AuditActor::user(owner.id))
            .org(other_org);
        for e in [&mine, &theirs] {
            state.storage.audit().record_event(e).await.unwrap();
        }

        let uri = format!("/organizations/{org}/audit/export");
        // Owner: a CSV with a header row, only this organization's events (the query cannot widen it).
        for uri in [
            format!("{uri}?format=csv"),
            format!("{uri}?format=csv&organization_id={other_org}"),
        ] {
            let res = authed(&app, Method::GET, &uri, &owner_token, None).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            assert!(res.content_type().starts_with("text/csv"));
            let text = res.text();
            assert_eq!(text.lines().next().unwrap(), CSV_COLUMNS.join(","));
            assert!(text.contains(&mine.id.to_string()));
            assert!(!text.contains(&theirs.id.to_string()));
        }
        let body: Value = authed(&app, Method::GET, &uri, &owner_token, None)
            .await
            .json();
        assert!(body["events"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["organization_id"] == org.to_string()));
        assert!(body["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["id"] == mine.id.to_string()));

        // Global admin: 200. Unknown organization: 404 for the admin, 403 for everyone else.
        let res = authed(&app, Method::GET, &uri, &admin_token, None).await;
        assert_eq!(res.status, StatusCode::OK);
        let unknown = format!("/organizations/{}/audit/export", Uuid::new_v4());
        assert_eq!(
            authed(&app, Method::GET, &unknown, &admin_token, None)
                .await
                .status,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            authed(&app, Method::GET, &unknown, &owner_token, None)
                .await
                .status,
            StatusCode::FORBIDDEN
        );
        // A member without the scope and an outsider: 403, even with a bad format (the
        // authorization check comes first, so a stranger learns nothing).
        for token in [&member_token, &outsider_token] {
            for u in [uri.clone(), format!("{uri}?format=xml")] {
                let res = authed(&app, Method::GET, &u, token, None).await;
                assert_eq!(res.status, StatusCode::FORBIDDEN, "{u}");
            }
        }
        // The owner of one organization cannot export another's.
        let res = authed(
            &app,
            Method::GET,
            &format!("/organizations/{other_org}/audit/export"),
            &member_token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);
        // A bad format is a 400 for an authorized caller.
        let res = authed(
            &app,
            Method::GET,
            &format!("{uri}?format=xml"),
            &owner_token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);

        for id in orgs.iter().rev() {
            let _ = state.storage.organizations().delete_organization(*id).await;
        }
        for id in [owner.id, member.id, outsider.id, admin.id] {
            let _ = state.storage.users().delete(id).await;
        }
    }

    /// W9.1: a settings write records the `configuration` type (`metadata.type`) and the events
    /// feed filters on it; another console event carries no type and is left out.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_settings_write_records_the_configuration_type_and_can_be_filtered() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, token) = user_with_token(&state, UserRole::Admin).await;
        let (person, _) = user_with_token(&state, UserRole::User).await;

        // Two settings writes (a webhook created, then deleted) and one read that is audited.
        let url = format!("https://hooks.example.com/configuration-type-{}", admin.id);
        let res = authed(
            &app,
            Method::POST,
            "/admin/webhooks",
            &token,
            Some(&json!({ "url": url })),
        )
        .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let hook = res.json()["id"].as_str().unwrap().to_string();
        let res = authed(
            &app,
            Method::DELETE,
            &format!("/admin/webhooks/{hook}"),
            &token,
            None,
        )
        .await;
        assert!(res.status.is_success(), "{}", res.text());
        let res = authed(
            &app,
            Method::GET,
            &format!("/admin/users/{}", person.id),
            &token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        let events = |query: String| {
            let (app, token) = (app.clone(), token.clone());
            async move {
                let res = authed(&app, Method::GET, &query, &token, None).await;
                assert_eq!(res.status, StatusCode::OK, "{}", res.text());
                let body: Value = res.json();
                body["events"].as_array().cloned().unwrap_or_default()
            }
        };
        let all = events(format!("/admin/audit/events?actor_id={}", admin.id)).await;
        let keys: Vec<&str> = all.iter().filter_map(|e| e["key"].as_str()).collect();
        assert!(keys.contains(&"Webhook.Created"), "{keys:?}");
        assert!(keys.contains(&"Admin.User.Viewed"), "{keys:?}");

        let config = events(format!(
            "/admin/audit/events?actor_id={}&type=configuration",
            admin.id
        ))
        .await;
        let mut keys: Vec<&str> = config.iter().filter_map(|e| e["key"].as_str()).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["Webhook.Created", "Webhook.Deleted"]);
        for e in &config {
            assert_eq!(e["metadata"]["type"], "configuration", "{e}");
            assert_eq!(e["actor"]["type"], "admin");
        }
        let viewed = all
            .iter()
            .find(|e| e["key"] == "Admin.User.Viewed")
            .expect("the view is audited");
        assert!(
            viewed["metadata"].get("type").is_none(),
            "only settings writes carry a type: {viewed}"
        );

        // The export takes the same filter; an unknown type is a 400 that does not echo it.
        let res = authed(
            &app,
            Method::GET,
            &format!(
                "/admin/audit/export/v2?format=json&actor_id={}&type=configuration",
                admin.id
            ),
            &token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(res.json()["events"].as_array().map(Vec::len), Some(2));
        let res = authed(
            &app,
            Method::GET,
            "/admin/audit/events?type=%3Cscript%3E",
            &token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);
        assert!(!res.text().contains("script"));

        for id in [admin.id, person.id] {
            let _ = state.storage.users().delete(id).await;
        }
    }
}
