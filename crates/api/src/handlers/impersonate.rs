//! Admin impersonation — Section 16 of RBAC_AND_LOGIN_PLAN.md
//!
//! Simplified Token Exchange (inspired by WorkOS + RFC 8693 `act` claim).
//! All impersonation actions are audit-logged with both admin and target user IDs.
//! Impersonated tokens include `act` claim (RFC 8693 §4.1) for traceability.
//!
//! Endpoints:
//!   POST   /admin/impersonate/:user_id                  — Start impersonation
//!   DELETE /admin/impersonate/sessions/:session_id       — End impersonation
//!   GET    /admin/impersonate/active                     — List active sessions
//!   POST   /admin/impersonate/sessions/:session_id/revoke — Emergency revoke
//!   GET    /admin/impersonation-logs            — Audit history

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use treato_common::audit::AuditTarget;
use treato_common::{AuditAction, ImpersonationLog};
use uuid::Uuid;

use super::login::{extract_ip, extract_ua};
use super::register::ErrorResponse;
use crate::AppState;

// ── Request / Response types ────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct ImpersonateRequest {
    /// Reason for impersonation (required, min 10 chars for HIPAA audit)
    pub reason: Option<String>,
    /// Duration in minutes (1-60, default 30)
    pub duration_minutes: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct ImpersonateResponse {
    pub session_id: String,
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub expires_at: String,
    pub target_user: TargetUserInfo,
    pub is_impersonation: bool,
}

#[derive(Debug, Serialize)]
pub struct TargetUserInfo {
    pub id: String,
    pub name: Option<String>,
    pub phone: Option<String>,
    pub email: String,
}

#[derive(Debug, Serialize)]
pub struct EndImpersonationResponse {
    pub message: String,
    pub session_id: String,
    pub duration_seconds: i64,
}

#[derive(Debug, Serialize)]
pub struct ActiveSession {
    pub id: String,
    pub impersonator: ActorInfo,
    pub target_user: TargetUserInfo,
    pub reason: String,
    pub created_at: String,
    pub expires_at: String,
    pub ip_address: String,
}

#[derive(Debug, Serialize)]
pub struct ActorInfo {
    pub id: String,
    pub name: Option<String>,
    pub email: String,
}

#[derive(Debug, Serialize)]
pub struct ActiveSessionsResponse {
    pub sessions: Vec<ActiveSession>,
    pub total: usize,
}

#[derive(Debug, Deserialize)]
pub struct RevokeRequest {
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct RevokeResponse {
    pub message: String,
    pub session_id: String,
    pub revoked_by: String,
}

// ── Guards ──────────────────────────────────────────────────────

/// Global roles that make a user admin-class (never impersonated).
const ADMIN_ROLES: [&str; 2] = ["admin", "super_admin"];

fn role_lookup_unavailable() -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(ErrorResponse {
            error: "Service unavailable".to_string(),
        }),
    )
}

/// Refuse to impersonate an admin-class user: `users.role` admin or super_admin, or any global
/// admin role. `roles` is the target's global-role lookup; a failed lookup refuses with 503
/// (fail closed: an unreadable role store must not read as "no roles"). On success returns the
/// target's global roles, for the token's claims.
pub(crate) fn refuse_admin_class_target(
    target: &treato_common::User,
    roles: treato_common::Result<Vec<String>>,
) -> Result<Vec<String>, (StatusCode, Json<ErrorResponse>)> {
    if target.console_role().is_some() {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "Cannot impersonate admin users".to_string(),
            }),
        ));
    }
    let roles = roles.map_err(|e| {
        tracing::error!(target_user_id = %target.id, error = %e, "Impersonation target role lookup failed");
        role_lookup_unavailable()
    })?;
    if roles.iter().any(|r| ADMIN_ROLES.contains(&r.as_str())) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "Cannot impersonate users with admin roles".to_string(),
            }),
        ));
    }
    Ok(roles)
}

/// Whether the token carries impersonation claims (`act` or the legacy `impersonator_id`).
pub(crate) fn is_impersonation(claims: &treato_auth_core::Claims) -> bool {
    claims.act.is_some() || claims.impersonator_id.is_some()
}

/// Whether an impersonation token's session is still open: its `impersonation_sessions` row
/// exists, names the same administrator, target and token id (`jti`), has not been ended or
/// revoked (`ended_at`) and has not expired. Ending or revoking a session sets `ended_at`, so
/// this is what makes `DELETE /admin/impersonate/sessions/:id` and the emergency revoke take
/// effect at once in treato-auth; the cache blocklist key is kept for other consumers.
///
/// A token without `act`, or whose `act.session_id` or `jti` does not parse, is not live. The
/// lookup error is returned so callers fail closed.
pub(crate) async fn impersonation_is_live(
    state: &AppState,
    claims: &treato_auth_core::Claims,
) -> treato_common::Result<bool> {
    let Some(act) = claims.act.as_ref() else {
        return Ok(false);
    };
    let parsed = (
        act.session_id.as_deref().map(Uuid::parse_str),
        claims.jti.as_deref().map(Uuid::parse_str),
    );
    let (Some(Ok(session_id)), Some(Ok(jti))) = parsed else {
        return Ok(false);
    };
    let Some(session) = state
        .storage
        .lockout()
        .get_impersonation_session(session_id)
        .await?
    else {
        return Ok(false);
    };
    Ok(session.ended_at.is_none()
        && session.expires_at > Utc::now()
        && session.access_token_jti == Some(jti)
        && session.admin_id.to_string() == act.sub
        && session.target_user_id.to_string() == claims.sub)
}

// ── POST /admin/impersonate/:user_id ────────────────────────────

/// Start an impersonation session. Issues a scoped JWT with `act` claim.
///
/// Requires `admin:impersonate` permission. Target must not be an admin.
/// Max 60 minutes, no refresh token, mandatory reason (≥10 chars).
pub async fn impersonate_user(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Path(user_id): Path<String>,
    Json(req): Json<ImpersonateRequest>,
) -> Result<Json<ImpersonateResponse>, (StatusCode, Json<ErrorResponse>)> {
    // Check if impersonation is enabled
    if !state.config.security.allow_admin_impersonation {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "Admin impersonation is disabled".to_string(),
            }),
        ));
    }

    let target_id = Uuid::parse_str(&user_id).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Invalid user ID".to_string(),
            }),
        )
    })?;

    // Validate reason (HIPAA requirement: ≥10 chars)
    let reason = req.reason.as_deref().unwrap_or("");
    if reason.len() < 10 {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Reason must be at least 10 characters (HIPAA requirement)".to_string(),
            }),
        ));
    }

    // Validate duration (1-60 minutes, default 30)
    let duration_minutes = req.duration_minutes.unwrap_or(30).clamp(1, 60);
    let ttl_secs = duration_minutes * 60;

    // Can't impersonate yourself
    if target_id == admin_id {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Cannot impersonate yourself".to_string(),
            }),
        ));
    }

    // Only an Owner (`users.role = super_admin`) may impersonate. The console role is the only
    // source: a `user_global_roles` row of `admin` or `super_admin` is backendgo platform power
    // and never grants a console right (founder decision, 28 Oct 2026).
    let admin_user = state
        .storage
        .users()
        .get(admin_id)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".to_string(),
                }),
            )
        })?
        .ok_or((
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Admin not found".to_string(),
            }),
        ))?;
    if admin_user.console_role() < Some(treato_common::ConsoleRole::Owner) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "Requires admin role for impersonation".to_string(),
            }),
        ));
    }

    // Rate limit: max 10 impersonation sessions per admin per hour
    let recent_count = state
        .storage
        .lockout()
        .count_recent_impersonations(admin_id, 1)
        .await
        .unwrap_or(0);
    if recent_count >= 10 {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(ErrorResponse {
                error: "Rate limit exceeded: max 10 impersonation sessions per hour".to_string(),
            }),
        ));
    }

    // Get target user
    let target = state
        .storage
        .users()
        .get(target_id)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".to_string(),
                }),
            )
        })?
        .ok_or((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "User not found".to_string(),
            }),
        ))?;

    // An unclaimed clinic-registered placeholder belongs to nobody yet: nobody, staff
    // included, gets a session on it until the person proves the number and answers "Yes"
    // (placeholder identities A4).
    if target.is_unclaimed_placeholder() {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: "Cannot impersonate an unclaimed clinic-registered account".to_string(),
            }),
        ));
    }

    // Can't impersonate admins (privilege escalation prevention).
    //
    // SECURITY: this is a privilege-escalation GUARD, not a UI hint, so it
    // intentionally reads the authoritative SQL role store and FAILS CLOSED —
    // do NOT switch this to AppState::resolve_global_roles (the OpenFGA hint
    // resolver fails OPEN to empty, which would weaken this guard if OpenFGA
    // were unreachable).
    let target_roles = state.storage.rbac().get_global_roles(target_id).await;
    let target_global_roles = refuse_admin_class_target(&target, target_roles)?;

    let ip = extract_ip(&headers);
    let ua = extract_ua(&headers);
    let session_id = Uuid::new_v4();
    let expires_at = Utc::now() + chrono::Duration::seconds(ttl_secs as i64);

    // Build target user's RBAC claims from the guard's lookup (privilege ceiling: the guard
    // already refused any admin role, so none can be in here).

    let treato_claims = Some(treato_auth_core::TreatoClaims {
        mfa_enabled: false,
        global_roles: target_global_roles,
        active_org: None, // No org context during impersonation
        ..Default::default()
    });

    // Create impersonation token with act claim
    let (access_token, jti) = state
        .jwt_service
        .create_impersonation_token(
            target.id,
            target.token_email(),
            target.name.as_deref(),
            target.phone.as_deref(),
            admin_id,
            admin_user.token_email(),
            admin_user.name.as_deref(),
            session_id,
            ttl_secs,
            treato_claims,
        )
        .map_err(|e| {
            tracing::error!("Failed to create impersonation token: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to create token".to_string(),
                }),
            )
        })?;

    // Log impersonation session (with JTI for blocklist)
    let log = ImpersonationLog {
        id: session_id,
        admin_id,
        target_user_id: target.id,
        reason: Some(reason.to_string()),
        started_at: Utc::now(),
        expires_at,
        ip_address: Some(ip.clone()),
        user_agent: Some(ua.clone()),
        ended_at: None,
        end_reason: None,
        access_token_jti: Some(jti),
    };
    // The row is what makes the token valid (`impersonation_is_live`): without it the token
    // would be refused everywhere, so a failed write refuses the start instead.
    if let Err(e) = state
        .storage
        .lockout()
        .create_impersonation_session(&log)
        .await
    {
        tracing::error!(admin_id = %admin_id, error = %e, "Failed to store impersonation session");
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: "Service unavailable".to_string(),
            }),
        ));
    }

    // Audit log
    super::console_audit::record(
        &state,
        super::console_audit::admin_event(admin_id, &headers, AuditAction::AdminImpersonation)
            .target(AuditTarget::new("user", target.id))
            .target(AuditTarget::new("impersonation_session", session_id))
            .details(&format!(
                "Impersonated user {}. Reason: {}. Session: {}. Duration: {}min. JTI: {}",
                target.id, reason, session_id, duration_minutes, jti
            )),
    )
    .await;

    tracing::warn!(
        admin_id = %admin_id,
        target_user_id = %target.id,
        session_id = %session_id,
        ttl_secs = ttl_secs,
        jti = %jti,
        "Admin impersonation started"
    );

    Ok(Json(ImpersonateResponse {
        session_id: session_id.to_string(),
        access_token,
        token_type: "Bearer".to_string(),
        expires_in: ttl_secs,
        expires_at: expires_at.to_rfc3339(),
        target_user: TargetUserInfo {
            id: target.id.to_string(),
            name: target.name.clone(),
            phone: target.phone.clone(),
            email: target.email,
        },
        is_impersonation: true,
    }))
}

// ── GET /admin/impersonation-logs ───────────────────────────────

/// One impersonation session as the console shows it: both parties' ids and current emails
/// (`null` once an account is gone). The token's `jti` stays server-side.
#[derive(Debug, Serialize)]
pub struct ImpersonationLogView {
    pub id: Uuid,
    pub admin_id: Uuid,
    pub admin_email: Option<String>,
    pub target_user_id: Uuid,
    pub target_user_email: Option<String>,
    pub reason: Option<String>,
    pub started_at: chrono::DateTime<chrono::Utc>,
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub ended_at: Option<chrono::DateTime<chrono::Utc>>,
    pub end_reason: Option<String>,
    pub ip_address: Option<String>,
}

/// View impersonation audit history (the latest 100 sessions, newest first).
pub async fn get_impersonation_logs(
    State(state): State<AppState>,
    Extension(_admin_id): Extension<Uuid>,
) -> Result<Json<Vec<ImpersonationLogView>>, StatusCode> {
    let logs = state
        .storage
        .lockout()
        .get_impersonation_logs_with_emails(100)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(
        logs.into_iter()
            .map(|l| ImpersonationLogView {
                id: l.log.id,
                admin_id: l.log.admin_id,
                admin_email: l.admin_email,
                target_user_id: l.log.target_user_id,
                target_user_email: l.target_email,
                reason: l.log.reason,
                started_at: l.log.started_at,
                expires_at: l.log.expires_at,
                ended_at: l.log.ended_at,
                end_reason: l.log.end_reason,
                ip_address: l.log.ip_address,
            })
            .collect(),
    ))
}

// ── DELETE /admin/impersonate/:session_id ───────────────────────

/// End an impersonation session. Adds the token JTI to Redis blocklist.
pub async fn end_impersonation(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
) -> Result<Json<EndImpersonationResponse>, (StatusCode, Json<ErrorResponse>)> {
    let session_uuid = Uuid::parse_str(&session_id).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Invalid session ID".to_string(),
            }),
        )
    })?;

    // End the session in DB
    let session = state
        .storage
        .lockout()
        .end_impersonation_session(session_uuid, "manual")
        .await
        .map_err(|e| {
            tracing::error!("Failed to end impersonation session: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".to_string(),
                }),
            )
        })?
        .ok_or((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "Session not found or already ended".to_string(),
            }),
        ))?;

    // Add JTI to Redis blocklist so the token is immediately rejected
    if let Some(jti) = session.access_token_jti {
        let remaining_secs = (session.expires_at - Utc::now()).num_seconds().max(0) as u64;
        if remaining_secs > 0 {
            let blocklist_key = format!("impersonation:blocked:{}", jti);
            let _ = state.cache.set(&blocklist_key, "1", remaining_secs).await;
        }
    }

    let duration_seconds = (Utc::now() - session.started_at).num_seconds();

    // Audit log
    super::console_audit::record(
        &state,
        super::console_audit::admin_event(
            admin_id,
            &headers,
            treato_common::AuditAction::AdminImpersonation,
        )
        .target(AuditTarget::new("impersonation_session", session_uuid))
        .target(AuditTarget::new("user", session.target_user_id))
        .details(&format!(
            "Ended impersonation session {}. Duration: {}s",
            session_uuid, duration_seconds
        )),
    )
    .await;

    tracing::info!(
        admin_id = %admin_id,
        session_id = %session_uuid,
        duration_seconds = duration_seconds,
        "Impersonation session ended"
    );

    Ok(Json(EndImpersonationResponse {
        message: "Impersonation session ended".to_string(),
        session_id: session_uuid.to_string(),
        duration_seconds,
    }))
}

// ── GET /admin/impersonate/active ───────────────────────────────

/// List all currently active impersonation sessions.
pub async fn list_active_sessions(
    State(state): State<AppState>,
    Extension(_admin_id): Extension<Uuid>,
) -> Result<Json<ActiveSessionsResponse>, (StatusCode, Json<ErrorResponse>)> {
    let sessions = state
        .storage
        .lockout()
        .get_active_impersonation_sessions()
        .await
        .map_err(|e| {
            tracing::error!("Failed to list active sessions: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".to_string(),
                }),
            )
        })?;

    // Enrich with user info
    let mut active: Vec<ActiveSession> = Vec::with_capacity(sessions.len());
    for s in &sessions {
        let admin_user = state.storage.users().get(s.admin_id).await.ok().flatten();
        let target_user = state
            .storage
            .users()
            .get(s.target_user_id)
            .await
            .ok()
            .flatten();

        active.push(ActiveSession {
            id: s.id.to_string(),
            impersonator: ActorInfo {
                id: s.admin_id.to_string(),
                name: admin_user.as_ref().and_then(|u| u.name.clone()),
                email: admin_user.map(|u| u.email.clone()).unwrap_or_default(),
            },
            target_user: TargetUserInfo {
                id: s.target_user_id.to_string(),
                name: target_user.as_ref().and_then(|u| u.name.clone()),
                phone: target_user.as_ref().and_then(|u| u.phone.clone()),
                email: target_user.map(|u| u.email.clone()).unwrap_or_default(),
            },
            reason: s.reason.clone().unwrap_or_default(),
            created_at: s.started_at.to_rfc3339(),
            expires_at: s.expires_at.to_rfc3339(),
            ip_address: s.ip_address.clone().unwrap_or_default(),
        });
    }

    let total = active.len();
    Ok(Json(ActiveSessionsResponse {
        sessions: active,
        total,
    }))
}

// ── POST /admin/impersonate/:session_id/revoke ──────────────────

/// Emergency revoke an impersonation session (any admin with permission).
pub async fn revoke_impersonation(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
    Json(req): Json<RevokeRequest>,
) -> Result<Json<RevokeResponse>, (StatusCode, Json<ErrorResponse>)> {
    let session_uuid = Uuid::parse_str(&session_id).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Invalid session ID".to_string(),
            }),
        )
    })?;

    // End the session with revoke reason
    let session = state
        .storage
        .lockout()
        .end_impersonation_session(session_uuid, "revoked_by_admin")
        .await
        .map_err(|e| {
            tracing::error!("Failed to revoke impersonation session: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".to_string(),
                }),
            )
        })?
        .ok_or((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "Session not found or already ended".to_string(),
            }),
        ))?;

    // Add JTI to Redis blocklist
    if let Some(jti) = session.access_token_jti {
        let remaining_secs = (session.expires_at - Utc::now()).num_seconds().max(0) as u64;
        if remaining_secs > 0 {
            let blocklist_key = format!("impersonation:blocked:{}", jti);
            let _ = state.cache.set(&blocklist_key, "1", remaining_secs).await;
        }
    }

    // Audit log
    super::console_audit::record(
        &state,
        super::console_audit::admin_event(
            admin_id,
            &headers,
            treato_common::AuditAction::AdminImpersonation,
        )
        .target(AuditTarget::new("impersonation_session", session_uuid))
        .target(AuditTarget::new("user", session.target_user_id))
        .details(&format!(
            "Emergency revoked impersonation session {}. Reason: {}",
            session_uuid,
            req.reason.as_deref().unwrap_or("none")
        )),
    )
    .await;

    tracing::warn!(
        revoking_admin_id = %admin_id,
        session_id = %session_uuid,
        original_admin_id = %session.admin_id,
        target_user_id = %session.target_user_id,
        "Impersonation session emergency revoked"
    );

    Ok(Json(RevokeResponse {
        message: "Impersonation session revoked".to_string(),
        session_id: session_uuid.to_string(),
        revoked_by: admin_id.to_string(),
    }))
}

#[cfg(test)]
pub(crate) mod tests {
    //! The impersonation guards: who may be impersonated, fail-closed role lookups, and that an
    //! ended or revoked session's token stops working at once. Tests marked DB-backed return at
    //! once when `TREATO_TEST_DATABASE_URL` is unset; the others run everywhere.

    use axum::http::{Method, StatusCode};
    use axum::Router;
    use serde_json::json;
    use treato_common::{User, UserRole, UserStatus};
    use uuid::Uuid;

    use super::*;
    use crate::middleware::suspension_tests::{call, make_user, session_token};
    use crate::test_support::{app_for, test_database_url, test_state};

    fn user_with_role(role: UserRole) -> User {
        let mut user = User::new("guard@example.invalid".to_string(), String::new());
        user.role = role;
        user
    }

    /// Start an impersonation of `target` by `admin` through the route; returns the token and
    /// the session id.
    pub(crate) async fn start_impersonation(
        state: &AppState,
        app: &Router,
        admin: &User,
        target: &User,
    ) -> (String, String) {
        let (admin_token, _) = session_token(state, admin).await;
        let res = call(
            app,
            Method::POST,
            &format!("/admin/impersonate/{}", target.id),
            &admin_token,
            Some(json!({ "reason": "support ticket 12345", "duration_minutes": 5 })),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body = res.json();
        (
            body["access_token"].as_str().unwrap().to_string(),
            body["session_id"].as_str().unwrap().to_string(),
        )
    }

    async fn try_impersonate(app: &Router, admin_token: &str, target: Uuid) -> StatusCode {
        call(
            app,
            Method::POST,
            &format!("/admin/impersonate/{target}"),
            admin_token,
            Some(json!({ "reason": "support ticket 12345" })),
        )
        .await
        .status
    }

    #[test]
    fn admin_class_targets_are_refused_and_a_failed_lookup_fails_closed() {
        for role in [UserRole::Admin, UserRole::SuperAdmin] {
            let err = refuse_admin_class_target(&user_with_role(role), Ok(Vec::new())).unwrap_err();
            assert_eq!(err.0, StatusCode::FORBIDDEN, "{role:?}");
        }
        for role in ADMIN_ROLES {
            let err = refuse_admin_class_target(
                &user_with_role(UserRole::User),
                Ok(vec!["doctor".to_string(), role.to_string()]),
            )
            .unwrap_err();
            assert_eq!(err.0, StatusCode::FORBIDDEN, "{role}");
        }
        // The lookup failing is not "no roles".
        let err = refuse_admin_class_target(
            &user_with_role(UserRole::User),
            Err(treato_common::Error::Storage("down".to_string())),
        )
        .unwrap_err();
        assert_eq!(err.0, StatusCode::SERVICE_UNAVAILABLE);

        let roles = refuse_admin_class_target(
            &user_with_role(UserRole::User),
            Ok(vec!["doctor".to_string()]),
        )
        .unwrap();
        assert_eq!(roles, vec!["doctor".to_string()]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn impersonation_claims_are_recognised() {
        let state = test_state().await;
        let claims = |act: bool, legacy: bool| {
            let token = state
                .jwt_service
                .create_access_token(Uuid::new_v4(), "c@example.invalid", None)
                .unwrap();
            let mut claims = state.jwt_service.verify_access_token(&token).unwrap();
            if act {
                claims.act = Some(treato_auth_core::jwt::ActorClaim {
                    sub: Uuid::new_v4().to_string(),
                    email: None,
                    name: None,
                    session_id: None,
                });
            }
            if legacy {
                claims.impersonator_id = Some(Uuid::new_v4().to_string());
            }
            claims
        };
        assert!(!is_impersonation(&claims(false, false)));
        assert!(is_impersonation(&claims(true, false)));
        assert!(is_impersonation(&claims(false, true)));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_impersonation_token_cannot_mint_codes_or_approvals() {
        // Runs everywhere: the refusal comes before any lookup.
        let state = test_state().await;
        let (token, _) = state
            .jwt_service
            .create_impersonation_token(
                Uuid::new_v4(),
                "t@example.invalid",
                None,
                None,
                Uuid::new_v4(),
                "a@example.invalid",
                None,
                Uuid::new_v4(),
                300,
                None,
            )
            .unwrap();
        let claims = state.jwt_service.verify_access_token(&token).unwrap();
        let err = crate::handlers::require_user_subject_without_session(&state, &claims)
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_class_users_cannot_be_impersonated() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let admin = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
        let (admin_token, _) = session_token(&state, &admin).await;

        // users.role = admin with no global role row: refused (it was allowed before).
        let role_admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
        assert_eq!(
            try_impersonate(&app, &admin_token, role_admin.id).await,
            StatusCode::FORBIDDEN
        );
        let super_admin = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
        assert_eq!(
            try_impersonate(&app, &admin_token, super_admin.id).await,
            StatusCode::FORBIDDEN
        );
        // users.role = user holding the global admin role: refused.
        let rbac_admin = make_user(&state, UserStatus::Active, UserRole::User).await;
        state
            .storage
            .rbac()
            .assign_global_role(rbac_admin.id, "admin", Some(admin.id))
            .await
            .unwrap();
        assert_eq!(
            state
                .storage
                .rbac()
                .get_global_roles(rbac_admin.id)
                .await
                .unwrap(),
            vec!["admin".to_string()],
            "the roles table must hold the admin role for this test"
        );
        assert_eq!(
            try_impersonate(&app, &admin_token, rbac_admin.id).await,
            StatusCode::FORBIDDEN
        );

        // Control: an ordinary user can be impersonated.
        let plain = make_user(&state, UserStatus::Active, UserRole::User).await;
        assert_eq!(
            try_impersonate(&app, &admin_token, plain.id).await,
            StatusCode::OK
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_unclaimed_placeholder_cannot_be_impersonated() {
        // DB-backed. A clinic-registered placeholder nobody has claimed gets no session, not even
        // an Owner's impersonation: 409, and no session row is written.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let admin = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
        let (admin_token, _) = session_token(&state, &admin).await;
        let phone = format!("+9197{:08}", Uuid::new_v4().as_u128() % 100_000_000);
        let placeholder = Uuid::new_v4();
        state
            .storage
            .placeholders()
            .create(&treato_storage::placeholders::NewPlaceholder {
                id: placeholder,
                phone: &phone,
                given_name: "Lakshmi",
                family_name: None,
                clinic_id: Uuid::new_v4(),
                client_id: "treato-backend",
            })
            .await
            .unwrap();
        let before = state
            .storage
            .lockout()
            .count_recent_impersonations(admin.id, 1)
            .await
            .unwrap();

        assert_eq!(
            try_impersonate(&app, &admin_token, placeholder).await,
            StatusCode::CONFLICT
        );
        assert_eq!(
            state
                .storage
                .lockout()
                .count_recent_impersonations(admin.id, 1)
                .await
                .unwrap(),
            before,
            "no impersonation session was written"
        );

        // Control: an ordinary user can be impersonated.
        let plain = make_user(&state, UserStatus::Active, UserRole::User).await;
        assert_eq!(
            try_impersonate(&app, &admin_token, plain.id).await,
            StatusCode::OK
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_global_admin_role_does_not_let_a_console_admin_impersonate() {
        // DB-backed. A backendgo platform role in `user_global_roles` is not a console right:
        // only `users.role = super_admin` (Owner) impersonates (founder decision, 28 Oct 2026).
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
        for role in ["admin", "super_admin"] {
            state
                .storage
                .rbac()
                .assign_global_role(admin.id, role, Some(admin.id))
                .await
                .unwrap();
        }
        let (admin_token, _) = session_token(&state, &admin).await;
        let target = make_user(&state, UserStatus::Active, UserRole::User).await;
        assert_eq!(
            try_impersonate(&app, &admin_token, target.id).await,
            StatusCode::FORBIDDEN
        );
        // Control: an Owner with no global role still can.
        let owner = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
        let (owner_token, _) = session_token(&state, &owner).await;
        assert_eq!(
            try_impersonate(&app, &owner_token, target.id).await,
            StatusCode::OK
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ending_or_revoking_a_session_stops_its_token_at_once() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let admin = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
        let (admin_token, _) = session_token(&state, &admin).await;

        for end in ["end", "revoke"] {
            let target = make_user(&state, UserStatus::Active, UserRole::User).await;
            let (token, session_id) = start_impersonation(&state, &app, &admin, &target).await;
            for uri in ["/profile", "/userinfo"] {
                let res = call(&app, Method::GET, uri, &token, None).await;
                assert_eq!(res.status, StatusCode::OK, "{end} {uri}: {}", res.text());
            }
            // Read-only: a write is refused while the session is open.
            let res = call(&app, Method::PUT, "/profile", &token, Some(json!({}))).await;
            assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());

            let res = if end == "end" {
                call(
                    &app,
                    Method::DELETE,
                    &format!("/admin/impersonate/sessions/{session_id}"),
                    &admin_token,
                    None,
                )
                .await
            } else {
                call(
                    &app,
                    Method::POST,
                    &format!("/admin/impersonate/sessions/{session_id}/revoke"),
                    &admin_token,
                    Some(json!({ "reason": "test" })),
                )
                .await
            };
            assert_eq!(res.status, StatusCode::OK, "{end}: {}", res.text());

            for uri in ["/profile", "/userinfo"] {
                let res = call(&app, Method::GET, uri, &token, None).await;
                assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{end} {uri}");
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_impersonation_token_without_a_session_row_is_refused() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let admin = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
        let target = make_user(&state, UserStatus::Active, UserRole::User).await;
        // Signed by the service, but never recorded (or recorded and since purged).
        let (token, _) = state
            .jwt_service
            .create_impersonation_token(
                target.id,
                &target.email,
                None,
                None,
                admin.id,
                &admin.email,
                None,
                Uuid::new_v4(),
                300,
                None,
            )
            .unwrap();
        for uri in ["/profile", "/userinfo"] {
            let res = call(&app, Method::GET, uri, &token, None).await;
            assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{uri}");
        }
    }
}
