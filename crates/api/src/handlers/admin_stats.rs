//! Enhanced admin statistics and dashboard endpoints.
//!
//! Provides real-time stats, session management, and security event
//! feeds for the Lullaby admin dashboard.

use axum::{
    extract::{Path, Query, State},
    Extension, Json,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use lullaby_storage::organizations::{OrganizationListing, OrganizationSearch, OrganizationSort};

use crate::error::{ApiError, ErrorCode};
use crate::AppState;

// ── Enhanced Stats ────────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct EnhancedStatsResponse {
    // User counts
    pub total_users: usize,
    pub active_users: usize,
    pub suspended_users: usize,
    pub phone_users: usize,
    pub verified_emails: usize,
    pub admins: usize,
    // Session counts
    pub active_sessions: usize,
    // 2FA adoption
    pub users_with_2fa: usize,
    pub users_with_totp: usize,
    pub users_with_passkeys: usize,
    pub mfa_adoption_rate: f64,
    // Today's activity
    pub logins_today: usize,
    pub failed_logins_today: usize,
    pub registrations_today: usize,
    pub registrations_this_week: usize,
    pub registrations_this_month: usize,
    // OAuth
    pub total_apps: usize,
    pub total_orgs: usize,
    pub total_groups: usize,
    // Top login methods
    pub top_browsers: Vec<BrowserStat>,
}

#[derive(Debug, Serialize)]
pub struct BrowserStat {
    pub name: String,
    pub count: i64,
}

/// GET /admin/stats/enhanced — Comprehensive dashboard stats
///
/// Every number is counted in the database over all rows: users and registrations from `users`,
/// sign-ins from `login_attempts`, sessions from `sessions`.
pub async fn get_enhanced_stats(
    State(state): State<AppState>,
    Extension(_admin_id): Extension<Uuid>,
) -> Result<Json<EnhancedStatsResponse>, ApiError> {
    let users = state.storage.users().stats().await?;

    let now = chrono::Utc::now();
    let today_start = now
        .date_naive()
        .and_hms_opt(0, 0, 0)
        .map(|dt| dt.and_utc())
        .unwrap_or(now);

    let active_sessions = state.storage.sessions().count_active().await?;

    let mfa_rate = if users.total > 0 {
        (users.with_2fa as f64 / users.total as f64) * 100.0
    } else {
        0.0
    };

    let (logins_today, failed_today) = state
        .storage
        .audit()
        .login_counts_since(today_start)
        .await?;

    let total_apps = state.storage.clients().list().await?.len();
    let (_, total_orgs) = state
        .storage
        .organizations()
        .list_organization_summaries(None, 1, 0)
        .await?;
    let total_groups = state.storage.groups().count().await?;

    let browser_stats = state
        .storage
        .sessions()
        .count_by_login_method()
        .await?
        .into_iter()
        .map(|(name, count)| BrowserStat { name, count })
        .collect();

    Ok(Json(EnhancedStatsResponse {
        total_users: users.total,
        active_users: users.active,
        suspended_users: users.suspended,
        phone_users: users.phone_users,
        verified_emails: users.verified_emails,
        admins: users.admins,
        active_sessions,
        users_with_2fa: users.with_2fa,
        users_with_totp: users.with_totp,
        users_with_passkeys: users.with_passkeys,
        mfa_adoption_rate: mfa_rate,
        logins_today,
        failed_logins_today: failed_today,
        registrations_today: users.registered_since_today,
        registrations_this_week: users.registered_last_7_days,
        registrations_this_month: users.registered_last_30_days,
        total_apps,
        total_orgs,
        total_groups,
        top_browsers: browser_stats,
    }))
}

// ── Global Session Management ─────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct SessionListQuery {
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    /// Only this user's sessions.
    pub user_id: Option<Uuid>,
}

#[derive(Debug, Serialize)]
pub struct AdminSessionView {
    pub id: String,
    pub user_id: String,
    pub user_email: Option<String>,
    pub user_agent: Option<String>,
    pub ip_address: Option<String>,
    pub device_name: Option<String>,
    pub device_type: Option<String>,
    pub os: Option<String>,
    pub browser: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub created_at: String,
    pub expires_at: String,
}

#[derive(Debug, Serialize)]
pub struct AdminSessionListResponse {
    pub sessions: Vec<AdminSessionView>,
    pub total: usize,
}

/// GET /admin/sessions — List active sessions, newest first, across all users or one
/// (`?user_id=`), with `limit`/`offset` paging and the total.
pub async fn list_all_sessions(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: axum::http::HeaderMap,
    Query(query): Query<SessionListQuery>,
) -> Result<Json<AdminSessionListResponse>, ApiError> {
    // The list carries every account's email and device details: the read is audited.
    super::admin_users::audit_view(&state, &headers, admin_id, query.user_id, "sessions").await;
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0);

    let (sessions, total) = state
        .storage
        .sessions()
        .list_active_page(query.user_id, limit, offset)
        .await?;

    let views: Vec<AdminSessionView> = sessions
        .into_iter()
        .map(|(s, user_email)| AdminSessionView {
            id: s.id.to_string(),
            user_id: s.user_id.to_string(),
            user_email,
            user_agent: s.user_agent,
            ip_address: s.ip_address,
            device_name: s.device_name,
            device_type: s.device_type,
            os: s.os,
            browser: s.browser,
            country: s.country,
            city: s.city,
            created_at: s.created_at.to_rfc3339(),
            expires_at: s.expires_at.to_rfc3339(),
        })
        .collect();

    Ok(Json(AdminSessionListResponse {
        sessions: views,
        total,
    }))
}

/// DELETE /admin/sessions/:id — Force-revoke a session.
///
/// `404 {"error":"Session not found"}` for an id no session has (nothing is audited). The
/// session's account goes through `check_target`: only a super admin ends another
/// administrator's session (`403`), and an erased account's is `409`. Only a real deletion is
/// audited.
pub async fn admin_revoke_session(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: axum::http::HeaderMap,
    Path(session_id): Path<String>,
) -> Result<Json<serde_json::Value>, crate::error::ApiError> {
    use crate::error::ApiError;
    let session_uuid = Uuid::parse_str(&session_id)
        .map_err(|_| ApiError::from_code(ErrorCode::InvalidId, "Invalid session id"))?;
    let not_found = || ApiError::from_code(ErrorCode::SessionNotFound, "Session not found");

    let session = state
        .storage
        .sessions()
        .get(session_uuid)
        .await?
        .ok_or_else(not_found)?;
    let admin = super::admin_users::acting_admin(&state, admin_id).await?;
    if let Some(target) = state.storage.users().get(session.user_id).await? {
        super::admin_users::check_target(&admin, &target, false)?;
    }
    if !state.storage.sessions().remove(session_uuid).await? {
        return Err(not_found());
    }

    super::console_audit::record(
        &state,
        super::console_audit::admin_event(
            admin_id,
            &headers,
            lullaby_common::AuditAction::SessionRevoked,
        )
        .target(lullaby_common::audit::AuditTarget::new(
            "session",
            session_uuid,
        ))
        .target(lullaby_common::audit::AuditTarget::new(
            "user",
            session.user_id,
        ))
        .details("Admin force-revoked a session"),
    )
    .await;

    Ok(Json(serde_json::json!({
        "message": "Session revoked",
        "session_id": session_id
    })))
}

// ── Security Events Feed ──────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct SecurityEventsQuery {
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    /// `info`, `warning` or `critical`.
    pub severity: Option<String>,
    /// Only this user's events.
    pub user_id: Option<Uuid>,
}

#[derive(Debug, Serialize)]
pub struct SecurityEvent {
    pub id: String,
    pub user_id: String,
    pub user_email: Option<String>,
    pub action: String,
    pub ip_address: String,
    pub details: Option<String>,
    pub severity: String,
    pub timestamp: String,
}

#[derive(Debug, Serialize)]
pub struct SecurityEventsResponse {
    pub events: Vec<SecurityEvent>,
    pub total: usize,
    pub limit: usize,
    pub offset: usize,
}

/// GET /admin/security/events — Security event feed, newest first, filterable by user and
/// severity, paged with `limit`/`offset`. `total` counts every match.
pub async fn get_security_events(
    State(state): State<AppState>,
    Extension(_admin_id): Extension<Uuid>,
    Query(query): Query<SecurityEventsQuery>,
) -> Result<Json<SecurityEventsResponse>, ApiError> {
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let offset = query.offset.unwrap_or(0);
    let severity = match query
        .severity
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(s @ ("info" | "warning" | "critical")) => Some(s),
        Some(_) => {
            return Err(ApiError::from_code(
                ErrorCode::InvalidFilter,
                "severity must be info, warning or critical",
            ))
        }
    };

    let (rows, total) = state
        .storage
        .audit()
        .security_events_page(query.user_id, severity, limit, offset)
        .await?;

    let events = rows
        .into_iter()
        .map(|row| SecurityEvent {
            id: row.log.id.to_string(),
            user_id: row.log.user_id.to_string(),
            user_email: row.user_email,
            action: format!("{:?}", row.log.action),
            ip_address: row.log.ip_address,
            details: row.log.details,
            severity: row.severity,
            timestamp: row.log.timestamp.to_rfc3339(),
        })
        .collect();

    Ok(Json(SecurityEventsResponse {
        events,
        total,
        limit,
        offset,
    }))
}

// ── Organizations (platform view) ─────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct AdminOrganizationsQuery {
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    /// Name or slug, substring.
    pub q: Option<String>,
    /// `organization`, `department` or `team`.
    pub kind: Option<String>,
    /// `newest` (default), `oldest`, `name` or `members`.
    pub sort: Option<String>,
    /// `live` (default: everything not archived), `archived` or `all`.
    pub status: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AdminOrganizationView {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub kind: String,
    /// Active members.
    pub member_count: usize,
    pub has_sso: bool,
    /// Domains the organization has verified.
    pub domains: Vec<String>,
    pub created_at: String,
    /// `active`, `suspended` or `archived`.
    pub status: String,
    /// When it was archived (archived organizations only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AdminOrganizationsResponse {
    pub organizations: Vec<AdminOrganizationView>,
    pub total: usize,
    pub limit: usize,
    pub offset: usize,
}

/// GET /admin/organizations — every organization on the platform, newest first, with
/// `?q=`, `?status=` (archived organizations only with `archived` or `all`), `limit`/`offset`
/// and the total. Platform admins manage any of them through the
/// `/organizations/:org_id/...` routes.
pub async fn list_all_organizations(
    State(state): State<AppState>,
    Extension(_admin_id): Extension<Uuid>,
    Query(query): Query<AdminOrganizationsQuery>,
) -> Result<Json<AdminOrganizationsResponse>, ApiError> {
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0);
    let q = query.q.as_deref().map(str::trim).filter(|q| !q.is_empty());
    if q.is_some_and(|q| q.chars().count() > 100) {
        return Err(ApiError::from_code(
            ErrorCode::InvalidFilter,
            "Search term is too long",
        ));
    }
    let kind = match query.kind.as_deref().filter(|k| !k.is_empty()) {
        Some(k) => Some(lullaby_common::OrganizationKind::parse(k).ok_or_else(|| {
            ApiError::from_code(ErrorCode::InvalidFilter, "Unknown organization kind")
        })?),
        None => None,
    };
    let sort = match query.sort.as_deref().filter(|s| !s.is_empty()) {
        None | Some("newest") => OrganizationSort::Newest,
        Some("oldest") => OrganizationSort::Oldest,
        Some("name") => OrganizationSort::Name,
        Some("members") => OrganizationSort::Members,
        Some(_) => {
            return Err(ApiError::from_code(
                ErrorCode::InvalidFilter,
                "Unknown sort order",
            ))
        }
    };
    let listing = match query.status.as_deref().filter(|s| !s.is_empty()) {
        None | Some("live") => OrganizationListing::Live,
        Some("archived") => OrganizationListing::Archived,
        Some("all") => OrganizationListing::All,
        Some(_) => {
            return Err(ApiError::from_code(
                ErrorCode::InvalidFilter,
                "Unknown status filter",
            ))
        }
    };
    let (rows, total) = state
        .storage
        .organizations()
        .search_organizations(
            &OrganizationSearch {
                q,
                kind,
                sort,
                listing,
            },
            limit,
            offset,
        )
        .await?;
    let organizations = rows
        .into_iter()
        .map(|o| AdminOrganizationView {
            id: o.id.to_string(),
            name: o.name,
            slug: o.slug,
            kind: o.kind.as_str().to_string(),
            member_count: o.member_count,
            has_sso: o.has_sso,
            domains: o.domains,
            created_at: o.created_at.to_rfc3339(),
            status: o.status.as_str().to_string(),
            archived_at: o.archived_at.map(|t| t.to_rfc3339()),
        })
        .collect();
    Ok(Json(AdminOrganizationsResponse {
        organizations,
        total,
        limit,
        offset,
    }))
}

// ── Enhanced Health Check ─────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct DetailedHealthResponse {
    pub status: String,
    pub version: String,
    /// The git commit the binary was built from, when the build recorded it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<&'static str>,
    pub uptime_secs: u64,
    pub components: HealthComponents,
}

#[derive(Debug, Serialize)]
pub struct HealthComponents {
    pub database: ComponentHealth,
    pub cache: ComponentHealth,
}

#[derive(Debug, Serialize)]
pub struct ComponentHealth {
    pub status: String,
    pub latency_ms: Option<u64>,
}

static STARTED_AT: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();

/// When this process started: `main` calls it once at boot, so uptime counts from there.
pub fn started_at() -> std::time::Instant {
    *STARTED_AT.get_or_init(std::time::Instant::now)
}

/// GET /health/detailed — Detailed health check with component status
/// The git commit the binary was built from: `LULLABY_GIT_SHA` at compile time (the image build
/// sets it from its `REVISION` argument), if it looks like a commit id.
pub fn build_revision() -> Option<&'static str> {
    option_env!("LULLABY_GIT_SHA")
        .map(str::trim)
        .filter(|s| (7..=40).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// `GET /version`: the release this server is (the workspace version, also in `CHANGELOG.md` and
/// `web/package.json`) and the commit it was built from.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct VersionResponse {
    /// Semantic version, e.g. `0.1.0`.
    pub version: &'static str,
    /// Git commit id, when the build recorded one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<&'static str>,
}

#[utoipa::path(
    get,
    path = "/version",
    tag = "Health",
    responses((status = 200, description = "The server's version", body = VersionResponse))
)]
pub async fn version() -> Json<VersionResponse> {
    Json(VersionResponse {
        version: env!("CARGO_PKG_VERSION"),
        revision: build_revision(),
    })
}

pub async fn health_detailed(State(state): State<AppState>) -> Json<DetailedHealthResponse> {
    // Check database
    let db_start = std::time::Instant::now();
    let db_ok = state.storage.users().count().await.is_ok();
    let db_latency = db_start.elapsed().as_millis() as u64;

    // Check cache
    let cache_start = std::time::Instant::now();
    let cache_ok = state.cache.is_available().await;
    let cache_latency = cache_start.elapsed().as_millis() as u64;

    let overall = if db_ok { "healthy" } else { "degraded" };

    Json(DetailedHealthResponse {
        status: overall.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        revision: build_revision(),
        uptime_secs: started_at().elapsed().as_secs(),
        components: HealthComponents {
            database: ComponentHealth {
                status: if db_ok {
                    "up".to_string()
                } else {
                    "down".to_string()
                },
                latency_ms: Some(db_latency),
            },
            cache: ComponentHealth {
                status: if cache_ok {
                    "up".to_string()
                } else {
                    "unavailable".to_string()
                },
                latency_ms: Some(cache_latency),
            },
        },
    })
}
