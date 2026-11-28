//! Security-related handlers (login history, sessions, connected apps)

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use chrono::{DateTime, Utc};
use lullaby_core::Claims;
use serde::Serialize;
use uuid::Uuid;

use crate::error::{ApiError, ErrorCode};
use crate::AppState;

// ==================== Login History ====================

#[derive(Debug, Serialize)]
pub struct LoginHistoryEntry {
    pub id: String,
    pub success: bool,
    pub failure_reason: Option<String>,
    pub ip_address: String,
    pub user_agent: String,
    pub country: Option<String>,
    pub city: Option<String>,
    pub timestamp: DateTime<Utc>,
    /// Alias of `timestamp` for clients that prefer created_at naming.
    pub created_at: DateTime<Utc>,
    pub two_factor_used: Option<String>,
    /// Login method from DB (`password`, `phone_otp`, `email_otp`, `passkey`, `sso`, …).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Best-effort device name parsed from the user-agent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct LoginHistoryResponse {
    pub entries: Vec<LoginHistoryEntry>,
}

/// Get user's login history
pub async fn get_login_history(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<LoginHistoryResponse>, ApiError> {
    let attempts = state
        .storage
        .audit()
        .get_user_login_history(user_id, 50)
        .await?;

    let entries: Vec<LoginHistoryEntry> = attempts
        .into_iter()
        .map(|a| {
            let device_name = {
                let info = lullaby_storage::parse_user_agent(&a.user_agent);
                let name = info.device_name;
                if name.is_empty() || name == "Unknown device" {
                    None
                } else {
                    Some(name)
                }
            };
            let method = a.login_method.map(|m| {
                serde_json::to_string(&m)
                    .unwrap_or_default()
                    .trim_matches('"')
                    .to_string()
            });
            LoginHistoryEntry {
                id: a.id.to_string(),
                success: a.success,
                failure_reason: a.failure_reason.map(|r| format!("{:?}", r).to_lowercase()),
                ip_address: a.ip_address,
                user_agent: a.user_agent,
                country: a.country,
                city: a.city,
                timestamp: a.timestamp,
                created_at: a.timestamp,
                two_factor_used: a.two_factor_used.map(|m| format!("{:?}", m).to_lowercase()),
                method,
                device_name,
            }
        })
        .collect();

    Ok(Json(LoginHistoryResponse { entries }))
}

// ==================== Active Sessions ====================

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SessionInfo {
    pub id: String,
    pub app_source: Option<String>,
    pub device_name: Option<String>,
    pub device_type: Option<String>,
    pub os: Option<String>,
    pub browser: Option<String>,
    pub ip_address: String,
    pub location: Option<String>,
    /// City from the session row (before combining into `location`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    /// Country from the session row (before combining into `location`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_used: DateTime<Utc>,
    /// Alias of `last_used` for clients that prefer last_used_at naming.
    pub last_used_at: DateTime<Utc>,
    pub is_current: bool,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SessionsResponse {
    pub sessions: Vec<SessionInfo>,
    /// The user's `authz_version` now: a token carrying a lower value was
    /// minted before a membership or global-role change.
    pub authz_version: i64,
}

/// The caller's own session: the `sid` in their access token. `X-Session-Id` is read only for
/// a token without one; it never overrides the token.
fn caller_session_id(
    claims: Option<&Extension<Claims>>,
    headers: &axum::http::HeaderMap,
) -> Option<Uuid> {
    if let Some(sid) = claims.and_then(|c| c.sid.as_deref()) {
        return Uuid::parse_str(sid).ok();
    }
    headers
        .get("x-session-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| Uuid::parse_str(s).ok())
}

/// Get user's active sessions (non-expired, non-revoked) with rich device/geo info.
/// The session in the caller's token is marked current.
#[utoipa::path(
    get,
    path = "/sessions",
    tag = "Sessions",
    operation_id = "get_sessions",
    responses(
        (status = 200, description = "Success", body = SessionsResponse),
        (status = 401, body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn get_sessions(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    claims: Option<Extension<Claims>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<SessionsResponse>, ApiError> {
    let current_session_id = caller_session_id(claims.as_ref(), &headers);

    let mut sessions = state
        .storage
        .sessions()
        .get_active_for_user(user_id)
        .await?;
    // A bound session lists only the sessions its own organization's IdP signed in: the
    // person's other sessions (other organizations, ordinary sign-ins) are not shown.
    if let Some(org) = crate::sso_binding::current_or_none().sso_org_id {
        sessions.retain(|s| s.sso_org_id == Some(org));
    }

    let session_infos: Vec<SessionInfo> = sessions
        .into_iter()
        .map(|s| {
            let location = match (&s.city, &s.country) {
                (Some(city), Some(country)) => Some(format!("{}, {}", city, country)),
                (None, Some(country)) => Some(country.clone()),
                (Some(city), None) => Some(city.clone()),
                _ => None,
            };

            // Sanitize device_name for old sessions that may have junk values
            // like "device on device" stored before the is_junk guard was added.
            let device_name = s.device_name.and_then(|name| {
                let lower = name.to_lowercase();
                if lower.contains("device on device")
                    || lower.contains("unknown on unknown")
                    || lower == "device"
                    || lower == "unknown"
                {
                    None // Let the client fall back to browser/os
                } else {
                    Some(name)
                }
            });

            SessionInfo {
                id: s.id.to_string(),
                app_source: s.app_source,
                device_name,
                device_type: s.device_type,
                os: s.os,
                browser: s.browser,
                ip_address: s.ip_address.unwrap_or_default(),
                location,
                city: s.city.clone(),
                country: s.country.clone(),
                created_at: s.created_at,
                last_used: s.last_used,
                last_used_at: s.last_used,
                is_current: current_session_id == Some(s.id),
            }
        })
        .collect();

    let authz_version = state
        .storage
        .authz_outbox()
        .authz_version(user_id)
        .await
        .unwrap_or(0);
    Ok(Json(SessionsResponse {
        sessions: session_infos,
        authz_version,
    }))
}

/// Revoke a specific session
#[utoipa::path(
    delete,
    path = "/sessions/{id}",
    tag = "Sessions",
    operation_id = "revoke_session",
    params(("id" = String, Path)),
    responses(
        (status = 204, description = "Success"),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 403, description = "Not your session, or another session while a recovery hold is active and no `session_revoke_held` proof (made with a passkey or the authenticator app) was sent (`error: step_up_required`, `purpose: session_revoke_held`)", body = crate::openapi::ErrorBody),
        (status = 404, description = "Not found", body = crate::openapi::ErrorBody),
        (status = 401, body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn revoke_session(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    claims: Option<Extension<Claims>>,
    headers: axum::http::HeaderMap,
    Path(session_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let session_uuid = Uuid::parse_str(&session_id)
        .map_err(|_| ApiError::from_code(ErrorCode::InvalidSessionId, "Invalid session ID"))?;

    // Verify session belongs to user
    let session = state
        .storage
        .sessions()
        .get(session_uuid)
        .await?
        .ok_or(ApiError::from_code(
            ErrorCode::SessionNotFound,
            "Session not found",
        ))?;

    if session.user_id != user_id {
        return Err(ApiError::from_code(
            ErrorCode::NotYourSession,
            "Not your session",
        ));
    }
    // A bound session revokes only sessions of its own org; any other id is as good as unknown.
    if let Some(org) = crate::sso_binding::current_or_none().sso_org_id {
        if session.sso_org_id != Some(org) {
            return Err(ApiError::from_code(
                ErrorCode::SessionNotFound,
                "Session not found",
            ));
        }
    }

    // While a recovery hold is active, signing another session out needs a factor-made proof.
    if caller_session_id(claims.as_ref(), &headers) != Some(session_uuid) {
        super::recovery_hold::require_proof_to_sign_others_out(
            &state,
            &headers,
            user_id,
            claims.as_ref().map(|Extension(c)| c),
        )
        .await?;
    }

    state.storage.sessions().delete(session_uuid).await?;

    // Audit: record session revocation
    let audit = lullaby_common::AuditLog::new(user_id, lullaby_common::AuditAction::SessionRevoked)
        .with_details(&format!("session_id: {}", session_id));
    let _ = state.storage.audit().record_audit(&audit).await;

    Ok(StatusCode::NO_CONTENT)
}

/// Revoke all sessions except the caller's own (see [`caller_session_id`]). A token with no
/// session and no `X-Session-Id` header revokes every session.
#[utoipa::path(
    post,
    path = "/sessions/revoke-all",
    tag = "Sessions",
    operation_id = "revoke_all_sessions",
    responses(
        (status = 200, description = "How many sessions were ended", body = crate::openapi::RevokedCountResponse),
        (status = 403, description = "A recovery hold is active and no `session_revoke_held` proof (made with a passkey or the authenticator app) was sent (`error: step_up_required`, `purpose: session_revoke_held`)", body = crate::openapi::ErrorBody),
        (status = 401, body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn revoke_all_sessions(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    claims: Option<Extension<Claims>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let current_session_id = caller_session_id(claims.as_ref(), &headers);
    // While a recovery hold is active, signing the other sessions out needs a factor-made proof.
    super::recovery_hold::require_proof_to_sign_others_out(
        &state,
        &headers,
        user_id,
        claims.as_ref().map(|Extension(c)| c),
    )
    .await?;

    let revoked_count = if let Some(keep_id) = current_session_id {
        state
            .storage
            .sessions()
            .revoke_all_except(user_id, keep_id)
            .await?
    } else {
        // No current session header — revoke all
        let sessions = state
            .storage
            .sessions()
            .get_active_for_user(user_id)
            .await?;
        let mut count = 0;
        for session in sessions {
            let _ = state.storage.sessions().delete(session.id).await;
            count += 1;
        }
        count
    };

    // Audit: record all sessions revoked
    let audit = lullaby_common::AuditLog::new(user_id, lullaby_common::AuditAction::LogoutAll)
        .with_details(&format!("revoked_count: {}", revoked_count));
    let _ = state.storage.audit().record_audit(&audit).await;

    Ok(Json(serde_json::json!({
        "revoked_count": revoked_count
    })))
}

// ==================== Connected Apps ====================

#[derive(Debug, Serialize)]
pub struct ConnectedApp {
    pub client_id: String,
    pub client_name: String,
    pub scopes: Vec<String>,
    pub authorized_at: DateTime<Utc>,
    pub last_used: Option<DateTime<Utc>>,
    pub logo_url: Option<String>,
    pub description: Option<String>,
    pub first_party: bool,
}

#[derive(Debug, Serialize)]
pub struct ConnectedAppsResponse {
    pub apps: Vec<ConnectedApp>,
}

/// Get user's connected apps (OAuth clients with active tokens or consent)
pub async fn get_connected_apps(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<ConnectedAppsResponse>, ApiError> {
    // Get all consents for user
    let consents = state.storage.consent().list_for_user(user_id).await?;

    // Get all tokens for user
    let tokens = state.storage.tokens().get_by_user(user_id).await?;

    let mut apps_map: std::collections::HashMap<String, ConnectedApp> =
        std::collections::HashMap::new();

    // Add apps from consents
    for consent in &consents {
        if let Some(client) = state
            .storage
            .clients()
            .get(&consent.client_id)
            .await
            .ok()
            .flatten()
        {
            apps_map.insert(
                consent.client_id.clone(),
                ConnectedApp {
                    client_id: consent.client_id.clone(),
                    client_name: client.name.clone(),
                    scopes: consent.scopes.clone(),
                    authorized_at: consent.granted_at,
                    last_used: None,
                    logo_url: crate::branding_runtime::served_url(
                        &state,
                        &client.id,
                        "logo_url",
                        client.logo_url.clone(),
                    ),
                    description: client.description.clone(),
                    first_party: client.first_party,
                },
            );
        }
    }

    // Merge token data (for last_used and any token-only apps)
    for token in tokens {
        if !token.revoked {
            if let Some(client) = state
                .storage
                .clients()
                .get(&token.client_id)
                .await
                .ok()
                .flatten()
            {
                let entry =
                    apps_map
                        .entry(token.client_id.clone())
                        .or_insert_with(|| ConnectedApp {
                            client_id: token.client_id.clone(),
                            client_name: client.name.clone(),
                            scopes: token.scopes.clone(),
                            authorized_at: token.created_at,
                            last_used: None,
                            logo_url: crate::branding_runtime::served_url(
                                &state,
                                &client.id,
                                "logo_url",
                                client.logo_url.clone(),
                            ),
                            description: client.description.clone(),
                            first_party: client.first_party,
                        });

                if entry
                    .last_used
                    .map(|t| token.created_at > t)
                    .unwrap_or(true)
                {
                    entry.last_used = Some(token.created_at);
                }
            }
        }
    }

    let apps: Vec<ConnectedApp> = apps_map.into_values().collect();

    Ok(Json(ConnectedAppsResponse { apps }))
}

/// Revoke access for a connected app (tokens + consent)
pub async fn revoke_app(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path(client_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    // Revoke all tokens for this client
    state
        .storage
        .tokens()
        .revoke_by_user_and_client(user_id, &client_id)
        .await?;

    // Revoke consent
    let _ = state.storage.consent().revoke(user_id, &client_id).await;

    // Audit: record app revocation
    let audit = lullaby_common::AuditLog::new(user_id, lullaby_common::AuditAction::AppRevoked)
        .with_details(&format!("client_id: {}", client_id));
    let _ = state.storage.audit().record_audit(&audit).await;

    Ok(StatusCode::NO_CONTENT)
}

// ==================== Security Activity ====================

#[derive(Debug, Serialize)]
pub struct SecurityActivityEntry {
    pub id: String,
    pub action: String,
    pub description: String,
    pub ip_address: Option<String>,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct SecurityActivityResponse {
    pub events: Vec<SecurityActivityEntry>,
}

/// Human-readable description for audit actions shown to users.
fn describe_action(action: &str) -> &str {
    match action {
        "login" => "Signed in",
        "login_failed" => "Failed sign-in attempt",
        "logout" => "Signed out",
        "logout_all" => "Signed out all devices",
        "password_changed" => "Password changed",
        "password_reset_requested" => "Password reset requested",
        "password_reset_completed" => "Password reset completed",
        "totp_enabled" => "Two-factor authentication enabled",
        "totp_disabled" => "Two-factor authentication disabled",
        "passkey_added" => "Passkey added",
        "passkey_removed" => "Passkey removed",
        "backup_codes_regenerated" => "Backup codes regenerated",
        "backup_code_used" => "Backup code used for sign-in",
        "session_revoked" => "Device signed out",
        "app_revoked" => "Connected app removed",
        "email_verified" => "Email verified",
        "email_changed" => "Email address changed",
        "profile_updated" => "Profile updated",
        "device_trusted" => "Device marked as trusted",
        "device_removed" => "Trusted device removed",
        "data_exported" => "Data export requested",
        "suspicious_login" => "Suspicious sign-in detected",
        "account_deleted" => "Account deletion requested",
        _ => "Security event",
    }
}

/// Get user's recent security activity (user-facing audit log).
/// Only returns security-relevant events, not every audit entry.
pub async fn get_security_activity(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<SecurityActivityResponse>, ApiError> {
    let logs = state
        .storage
        .audit()
        .get_user_audit_logs(user_id, 30)
        .await?;

    // Filter to security-relevant actions only (skip profile_updated, avatar_changed, etc.)
    let security_actions = [
        "login",
        "login_failed",
        "logout",
        "logout_all",
        "password_changed",
        "password_reset_requested",
        "password_reset_completed",
        "totp_enabled",
        "totp_disabled",
        "passkey_added",
        "passkey_removed",
        "backup_codes_regenerated",
        "backup_code_used",
        "session_revoked",
        "app_revoked",
        "email_verified",
        "email_changed",
        "device_trusted",
        "device_removed",
        "data_exported",
        "suspicious_login",
        "account_deleted",
    ];

    let events: Vec<SecurityActivityEntry> = logs
        .into_iter()
        .filter(|log| {
            let action_str = serde_json::to_string(&log.action)
                .unwrap_or_default()
                .trim_matches('"')
                .to_string();
            security_actions.contains(&action_str.as_str())
        })
        .map(|log| {
            let action_str = serde_json::to_string(&log.action)
                .unwrap_or_default()
                .trim_matches('"')
                .to_string();
            SecurityActivityEntry {
                id: log.id.to_string(),
                action: action_str.clone(),
                description: describe_action(&action_str).to_string(),
                ip_address: if log.ip_address.is_empty() {
                    None
                } else {
                    Some(log.ip_address)
                },
                timestamp: log.timestamp,
            }
        })
        .collect();

    Ok(Json(SecurityActivityResponse { events }))
}

#[cfg(test)]
mod tests {
    //! The caller's own session comes from the `sid` in their access token. Each test needs
    //! sessions in the store, so it returns at once when `LULLABY_TEST_DATABASE_URL` is unset.

    use axum::body::Body;
    use axum::http::{header, Method, Request, StatusCode};
    use lullaby_common::{Session, UserRole, UserStatus};
    use uuid::Uuid;

    use crate::middleware::suspension_tests::{make_user, session_token};
    use crate::test_support::{app_for, send, test_database_url, test_state};

    fn with_session_header(
        method: Method,
        uri: &str,
        token: &str,
        header_id: Uuid,
    ) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("x-session-id", header_id.to_string())
            .body(Body::empty())
            .expect("valid request")
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_token_names_the_current_session_and_sign_out_everywhere_keeps_it() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let user = make_user(&state, UserStatus::Active, UserRole::User).await;
        let (token, mine) = session_token(&state, &user).await;
        let other = Session::new(
            user.id,
            format!("hash-{}", Uuid::new_v4()),
            chrono::Utc::now() + chrono::Duration::hours(1),
        );
        state.storage.sessions().create(&other).await.unwrap();

        // A header naming another session does not make that one current.
        let res = send(
            &app,
            with_session_header(Method::GET, "/sessions", &token, other.id),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK);
        let sessions = res.json()["sessions"].as_array().cloned().unwrap();
        let current: Vec<_> = sessions
            .iter()
            .filter(|s| s["is_current"] == true)
            .map(|s| s["id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(current, vec![mine.to_string()]);

        // Nor does it make "sign out everywhere" sign the caller out instead of the other device.
        let res = send(
            &app,
            with_session_header(Method::POST, "/sessions/revoke-all", &token, other.id),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK);
        let sessions = state.storage.sessions();
        assert!(!sessions.get(mine).await.unwrap().unwrap().is_revoked);
        assert!(sessions.get(other.id).await.unwrap().unwrap().is_revoked);

        let _ = state.storage.users().delete(user.id).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sign_out_everywhere_without_a_header_keeps_the_callers_session() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let user = make_user(&state, UserStatus::Active, UserRole::User).await;
        let (token, mine) = session_token(&state, &user).await;
        let (_, other) = session_token(&state, &user).await;

        let res = send(
            &app,
            Request::builder()
                .method(Method::POST)
                .uri("/sessions/revoke-all")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK);
        assert_eq!(res.json()["revoked_count"], 1);
        let sessions = state.storage.sessions();
        let kept = sessions
            .get(mine)
            .await
            .unwrap()
            .expect("caller's session kept");
        assert!(!kept.is_revoked);
        assert!(sessions
            .get(other)
            .await
            .unwrap()
            .is_none_or(|s| s.is_revoked));

        let _ = state.storage.users().delete(user.id).await;
    }
}
