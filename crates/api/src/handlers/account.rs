//! Account management handlers (profile update, password change, account deletion, data export)

use axum::{extract::State, http::StatusCode, Extension, Json};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use treato_auth_core::{Claims, PasswordService};
use treato_common::{AuditAction, AuditLog};
use uuid::Uuid;
use validator::Validate;

use crate::error::ApiError;
use crate::sanitize;
use crate::AppState;

#[derive(Debug, Deserialize, Validate, utoipa::ToSchema)]
pub struct UpdateProfileRequest {
    #[validate(length(min = 1, max = 100))]
    pub name: Option<String>,
    #[validate(url)]
    pub avatar_url: Option<String>,
    #[validate(email)]
    pub recovery_email: Option<String>,
    pub security_alerts: Option<SecurityAlertsUpdate>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct SecurityAlertsUpdate {
    pub new_device_login: Option<bool>,
    pub password_changed: Option<bool>,
    pub two_factor_changed: Option<bool>,
    pub new_app_authorized: Option<bool>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
#[schema(as = UpdateProfileResponse)]
pub struct ProfileResponse {
    pub id: String,
    pub email: String,
    pub email_verified: bool,
    pub name: Option<String>,
    pub avatar_url: Option<String>,
    pub created_at: String,
    pub has_totp: bool,
    pub has_passkeys: bool,
    pub passkey_count: usize,
    pub recovery_email: Option<String>,
    pub recovery_email_verified: bool,
    pub security_alerts: SecurityAlertsResponse,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
#[schema(as = UpdateSecurityAlertsResponse)]
pub struct SecurityAlertsResponse {
    pub new_device_login: bool,
    pub password_changed: bool,
    pub two_factor_changed: bool,
    pub new_app_authorized: bool,
}

/// Update user profile
#[utoipa::path(
    put,
    path = "/profile",
    tag = "Account",
    operation_id = "update_profile",
    request_body = UpdateProfileRequest,
    responses(
        (status = 200, description = "Success", body = ProfileResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 404, description = "Not found", body = crate::openapi::ApiErrorPlain),
        (status = 401, response = crate::openapi::EmptyRefusal)
    ),
    security(("bearer" = []))
)]
pub async fn update_profile(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Json(req): Json<UpdateProfileRequest>,
) -> Result<Json<ProfileResponse>, ApiError> {
    req.validate()
        .map_err(|e| ApiError::bad_request("validation_failed", e.to_string()))?;

    let mut user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(ApiError::internal_from)?
        .ok_or(ApiError::not_found("user_not_found", "User not found"))?;

    // Update fields if provided — sanitize user input
    if let Some(name) = req.name {
        user.name = Some(sanitize::clean(&name));
    }
    if let Some(avatar_url) = req.avatar_url {
        user.avatar_url = Some(avatar_url);
    }
    if let Some(recovery_email) = req.recovery_email {
        let cleaned = sanitize::clean(&recovery_email);
        if cleaned != user.recovery_email.as_deref().unwrap_or("") {
            user.recovery_email = Some(cleaned);
            user.recovery_email_verified = false; // Reset verification on change
        }
    }
    if let Some(alerts) = req.security_alerts {
        if let Some(v) = alerts.new_device_login {
            user.security_alerts.new_device_login = v;
        }
        if let Some(v) = alerts.password_changed {
            user.security_alerts.password_changed = v;
        }
        if let Some(v) = alerts.two_factor_changed {
            user.security_alerts.two_factor_changed = v;
        }
        if let Some(v) = alerts.new_app_authorized {
            user.security_alerts.new_app_authorized = v;
        }
    }
    user.updated_at = Utc::now();

    state
        .storage
        .users()
        .update(&user)
        .await
        .map_err(ApiError::internal_from)?;

    // Audit log
    let audit = AuditLog::new(user_id, AuditAction::ProfileUpdated);
    let _ = state.storage.audit().record_audit(&audit).await;

    Ok(Json(ProfileResponse {
        id: user.id.to_string(),
        email: user.email,
        email_verified: user.email_verified,
        name: user.name,
        avatar_url: user.avatar_url,
        created_at: user.created_at.to_rfc3339(),
        has_totp: user.totp_enabled,
        has_passkeys: !user.webauthn_credentials.is_empty(),
        passkey_count: user.webauthn_credentials.len(),
        recovery_email: user.recovery_email,
        recovery_email_verified: user.recovery_email_verified,
        security_alerts: SecurityAlertsResponse {
            new_device_login: user.security_alerts.new_device_login,
            password_changed: user.security_alerts.password_changed,
            two_factor_changed: user.security_alerts.two_factor_changed,
            new_app_authorized: user.security_alerts.new_app_authorized,
        },
    }))
}

// ==================== Password Change ====================

#[derive(Debug, Deserialize, Validate, utoipa::ToSchema)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    #[validate(length(min = 8, max = 128))]
    pub new_password: String,
}

/// Wrong-password budget for `PUT /password`: this many tries per user per window.
const PASSWORD_CHANGE_MAX_ATTEMPTS: u64 = 5;
const PASSWORD_CHANGE_WINDOW_SECS: u64 = 15 * 60;

/// The session id a bearer token is bound to (`sid`), if it has one.
pub(crate) fn caller_session_id(claims: Option<&Claims>) -> Option<Uuid> {
    claims
        .and_then(|c| c.sid.as_deref())
        .and_then(|sid| Uuid::parse_str(sid).ok())
}

/// End every session of `user_id` except `keep` (the caller's own, when it has one). Rows are
/// revoked, not deleted, so a refresh token of a revoked session is refused as a revoked
/// family. With no session to keep, every session goes.
pub(crate) async fn revoke_other_sessions(
    state: &AppState,
    user_id: Uuid,
    keep: Option<Uuid>,
) -> treato_common::Result<()> {
    // `Uuid::nil()` is never a session id, so "all except nil" is "all".
    state
        .storage
        .sessions()
        .revoke_all_except(user_id, keep.unwrap_or_else(Uuid::nil))
        .await
        .map(|_| ())
}

/// Change user password
#[utoipa::path(
    put,
    path = "/password",
    tag = "Passwords",
    operation_id = "change_password",
    request_body = ChangePasswordRequest,
    responses(
        (status = 200, description = "Password changed", body = crate::openapi::MessageResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 401, description = "Wrong current password", body = crate::openapi::ApiErrorPlain),
        (status = 404, description = "Not found", body = crate::openapi::ApiErrorPlain),
        (status = 429, description = "Too many attempts", body = crate::openapi::ApiErrorPlain),
        (status = 503, description = "Unavailable", body = crate::openapi::ApiErrorPlain)
    ),
    security(("bearer" = []))
)]
pub async fn change_password(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    claims: Option<Extension<Claims>>,
    Json(req): Json<ChangePasswordRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    req.validate()
        .map_err(|e| ApiError::bad_request("validation_failed", e.to_string()))?;

    // Enforce password policy on new password
    let policy = super::sign_in_experience::password_policy(&state).await;
    if let Err(violations) = policy.validate(&req.new_password) {
        return Err(ApiError::bad_request(
            "password_policy",
            violations.join("; "),
        ));
    }

    // Known-breach check (after the policy, before hashing)
    let breach_warning = super::check_breach(&state, &req.new_password).await?;

    let mut user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(ApiError::internal_from)?
        .ok_or(ApiError::not_found("user_not_found", "User not found"))?;

    // Attempt cap on the current-password check: one atomic INCR+EXPIRE per try, before the
    // hash is compared, so parallel guesses cannot slip past the limit. Without a cache there is
    // no cap, so the check is refused rather than left unlimited.
    let attempts_key = format!("password_change_attempts:{user_id}");
    match state
        .cache
        .incr_with_ttl(&attempts_key, PASSWORD_CHANGE_WINDOW_SECS)
        .await
    {
        Ok(Some(n)) if n > PASSWORD_CHANGE_MAX_ATTEMPTS => {
            tracing::warn!(user_id = %user_id, "Password change attempt cap reached");
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_attempts",
                "Too many attempts. Try again later.",
            ));
        }
        Ok(Some(_)) => {}
        Ok(None) => {
            tracing::error!(user_id = %user_id, "Password change refused: attempt counter unavailable");
            return Err(ApiError::unavailable(
                "service_unavailable",
                "Service temporarily unavailable. Try again shortly.",
            ));
        }
        Err(e) => {
            tracing::error!(user_id = %user_id, error = %e, "Password change refused: attempt counter failed");
            return Err(ApiError::unavailable(
                "service_unavailable",
                "Service temporarily unavailable. Try again shortly.",
            ));
        }
    }

    // Verify current password (H3: use async to avoid blocking tokio runtime)
    if !PasswordService::verify_async(req.current_password.clone(), user.password_hash.clone())
        .await
        .map_err(ApiError::internal_from)?
    {
        return Err(ApiError::unauthorized(
            "wrong_password",
            "Current password is incorrect",
        ));
    }
    // The right password resets the budget (best effort: the key also expires on its own).
    let _ = state.cache.delete(&attempts_key).await;

    // Check password history — prevent reuse of recent passwords
    let history_count = policy.password_history_count;
    if history_count > 0 {
        for old_hash in user.password_history.iter().take(history_count) {
            if PasswordService::verify_async(req.new_password.clone(), old_hash.clone())
                .await
                .unwrap_or(false)
            {
                return Err(ApiError::bad_request(
                    "password_reused",
                    format!("Cannot reuse any of your last {} passwords", history_count),
                ));
            }
        }
    }

    // H3: Use async password hashing to avoid blocking the tokio runtime
    let new_hash = PasswordService::hash_async(req.new_password.clone())
        .await
        .map_err(ApiError::internal_from)?;

    // Save old hash to history before replacing
    user.password_history.insert(0, user.password_hash.clone());
    user.password_history.truncate(history_count.max(1));

    // A password the person chose themself: a console starting password is no longer owed a change.
    user.must_reset_password = false;
    let changed_at = Utc::now();
    user.updated_at = changed_at;

    state
        .storage
        .users()
        .update_and_set_password(
            &user,
            &new_hash,
            Some(&user.password_history),
            Some(changed_at),
        )
        .await
        .map_err(ApiError::internal_from)?;

    // Audit log
    let audit = AuditLog::new(user_id, AuditAction::PasswordChanged);
    let _ = state.storage.audit().record_audit(&audit).await;

    // Every other session was signed in with the old password: end them. The caller keeps the
    // session its token is bound to. The password is already changed, so a failure here is
    // logged and the caller can still use "sign out everywhere".
    let keep = caller_session_id(claims.as_ref().map(|Extension(c)| c));
    if let Err(e) = revoke_other_sessions(&state, user_id, keep).await {
        tracing::error!(user_id = %user_id, error = %e, "Could not revoke other sessions after password change");
    }

    // Notification email (async, non-blocking). The PasswordChanged audit row above fires the
    // `User.Data.Updated` hook.
    {
        let es = state.email_service.clone();
        let email = user.email.clone();
        let name = user.name.clone();
        let send_alert = user.security_alerts.password_changed;
        tokio::spawn(async move {
            if send_alert {
                let _ = es.send_password_changed(&email, name.as_deref()).await;
            }
        });
    }

    let mut body = serde_json::json!({
        "message": "Password changed successfully"
    });
    let warnings = super::warnings(breach_warning);
    if !warnings.is_empty() {
        body["warnings"] = serde_json::json!(warnings);
    }
    Ok(Json(body))
}

// ==================== Data Export (GDPR) ====================

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DataExportResponse {
    pub user: UserExport,
    pub sessions: Vec<SessionExport>,
    pub login_history: Vec<LoginExport>,
    pub connected_apps: Vec<AppExport>,
    pub exported_at: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct UserExport {
    pub id: String,
    pub email: String,
    pub email_verified: bool,
    pub name: Option<String>,
    pub avatar_url: Option<String>,
    pub created_at: String,
    pub totp_enabled: bool,
    pub passkey_count: usize,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SessionExport {
    pub id: String,
    pub user_agent: String,
    pub ip_address: String,
    pub created_at: String,
    pub last_used: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct LoginExport {
    pub timestamp: String,
    pub success: bool,
    pub ip_address: String,
    pub user_agent: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AppExport {
    pub client_id: String,
    pub client_name: String,
    pub scopes: Vec<String>,
}

/// Export all user data (GDPR compliance)
#[utoipa::path(
    get,
    path = "/account/export",
    tag = "Account",
    operation_id = "export_data",
    responses(
        (status = 200, description = "Success", body = DataExportResponse),
        (status = 404, description = "Not found", body = crate::openapi::ApiErrorPlain),
        (status = 401, response = crate::openapi::EmptyRefusal)
    ),
    security(("bearer" = []))
)]
pub async fn export_data(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<DataExportResponse>, ApiError> {
    let user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(ApiError::internal_from)?
        .ok_or(ApiError::not_found("user_not_found", "User not found"))?;

    // Get sessions
    let sessions = state
        .storage
        .sessions()
        .get_by_user(user_id)
        .await
        .map_err(ApiError::internal_from)?;

    // Get login history
    let login_history = state
        .storage
        .audit()
        .get_user_login_history(user_id, 100)
        .await
        .map_err(ApiError::internal_from)?;

    // Get connected apps
    let tokens = state
        .storage
        .tokens()
        .get_by_user(user_id)
        .await
        .map_err(ApiError::internal_from)?;

    let mut apps_map: std::collections::HashMap<String, AppExport> =
        std::collections::HashMap::new();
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
                apps_map
                    .entry(token.client_id.clone())
                    .or_insert_with(|| AppExport {
                        client_id: token.client_id.clone(),
                        client_name: client.name.clone(),
                        scopes: token.scopes.clone(),
                    });
            }
        }
    }

    // Audit log
    let audit = AuditLog::new(user_id, AuditAction::DataExported);
    let _ = state.storage.audit().record_audit(&audit).await;

    Ok(Json(DataExportResponse {
        user: UserExport {
            id: user.id.to_string(),
            email: user.email,
            email_verified: user.email_verified,
            name: user.name,
            avatar_url: user.avatar_url,
            created_at: user.created_at.to_rfc3339(),
            totp_enabled: user.totp_enabled,
            passkey_count: user.webauthn_credentials.len(),
        },
        sessions: sessions
            .into_iter()
            .map(|s| SessionExport {
                id: s.id.to_string(),
                user_agent: s.user_agent.unwrap_or_default(),
                ip_address: s.ip_address.unwrap_or_default(),
                created_at: s.created_at.to_rfc3339(),
                last_used: s.last_used.to_rfc3339(),
            })
            .collect(),
        login_history: login_history
            .into_iter()
            .map(|l| LoginExport {
                timestamp: l.timestamp.to_rfc3339(),
                success: l.success,
                ip_address: l.ip_address,
                user_agent: l.user_agent,
            })
            .collect(),
        connected_apps: apps_map.into_values().collect(),
        exported_at: Utc::now().to_rfc3339(),
    }))
}

// ==================== Legacy Account Deletion ====================

/// The legacy identity endpoint cannot perform an immediate hard delete.
/// Account deletion must use the canonical backend workflow, which records an
/// explicit scope, fresh proof, cancellation window, and durable cleanup work.
pub async fn delete_account() -> (StatusCode, &'static str) {
    (
        StatusCode::GONE,
        "Use POST /api/users/me/deletion with scope=account and confirmation=DELETE to request full account deletion.",
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{
        http::{Method, StatusCode},
        routing::{get, post, put},
        Extension, Router,
    };
    use treato_common::config::DatabaseConfig;
    use treato_storage::Storage;
    use uuid::Uuid;

    use super::{change_password, export_data, update_profile};
    use crate::test_support::{request, request_json, test_state, TestResponse};

    /// Storage pointed at a closed port: every query fails with a driver error
    /// that names the host, user and database.
    fn unreachable_storage() -> Arc<Storage> {
        let lazy = DatabaseConfig {
            max_connections: 1,
            acquire_timeout_secs: 2,
            ..Default::default()
        };
        Arc::new(
            Storage::connect_lazy(
                "postgres://treato:s3cret@127.0.0.1:1/treato_test_none",
                &lazy,
            )
            .expect("lazy storage"),
        )
    }

    fn assert_redacted(res: &TestResponse) {
        assert_eq!(res.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(res.content_type().starts_with("application/json"));
        assert_eq!(res.json(), serde_json::json!({ "error": "Internal error" }));
        let text = res.text().to_lowercase();
        for leak in [
            "sql",
            "database",
            "connect",
            "127.0.0.1",
            "s3cret",
            "treato_test",
        ] {
            assert!(!text.contains(leak), "body leaked {leak:?}: {text}");
        }
    }

    /// Mounts the handlers directly (the auth middleware would itself fail on the
    /// unreachable database first) so this runs the same with or without
    /// TREATO_TEST_DATABASE_URL.
    async fn app() -> Router {
        let mut state = test_state().await;
        state.storage = unreachable_storage();
        Router::new()
            .route("/account/profile", put(update_profile))
            .route("/account/password", post(change_password))
            .route("/account/export", get(export_data))
            .layer(Extension(Uuid::new_v4()))
            .with_state(state)
    }

    #[tokio::test]
    async fn update_profile_storage_failure_is_a_redacted_500() {
        let res = request_json(
            &app().await,
            Method::PUT,
            "/account/profile",
            &serde_json::json!({ "name": "Asha" }),
        )
        .await;
        assert_redacted(&res);
    }

    #[tokio::test]
    async fn change_password_storage_failure_is_a_redacted_500() {
        let res = request_json(
            &app().await,
            Method::POST,
            "/account/password",
            &serde_json::json!({
                "current_password": "old-Password-1!",
                "new_password": "Brand-New-Passw0rd!x9",
            }),
        )
        .await;
        assert_redacted(&res);
    }

    #[tokio::test]
    async fn export_data_storage_failure_is_a_redacted_500() {
        let res = request(&app().await, Method::GET, "/account/export").await;
        assert_redacted(&res);
    }

    #[tokio::test]
    async fn client_errors_keep_their_message() {
        let res = request_json(
            &app().await,
            Method::POST,
            "/account/password",
            &serde_json::json!({ "current_password": "x", "new_password": "short" }),
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);
        assert!(res.json()["error"].is_string());
    }
}
