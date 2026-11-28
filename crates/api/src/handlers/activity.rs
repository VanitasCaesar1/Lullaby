//! Account activity handler — Google-style security timeline
//!
//! `GET /account/activity?limit=&before=` merges the user's audit log and sign-in attempts,
//! newest first. A page holds at most `limit` events (default 100, at most 200); `next_cursor`
//! is the `before` of the next page, absent on the last one. Sign-ins carry the place the
//! GeoIP lookup gave and a readable device; every field older clients read is unchanged.

use axum::{
    extract::{Query, State},
    Extension, Json,
};
use chrono::{DateTime, Utc};
use lullaby_storage::parse_user_agent;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::ApiError;
use crate::AppState;

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ActivityEvent {
    pub id: String,
    pub event_type: String,
    pub description: String,
    pub ip_address: String,
    pub user_agent: String,
    pub timestamp: DateTime<Utc>,
    pub details: Option<String>,
    pub icon: String,
    pub severity: String, // "info", "warning", "critical"
    /// "City, Country", the country alone, or absent when unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Readable device from the user agent ("Chrome on macOS"), absent when there is none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
}

const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 200;

#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ActivityQuery {
    pub limit: Option<usize>,
    /// RFC 3339; only events strictly older are returned.
    pub before: Option<DateTime<Utc>>,
}

fn device_of(user_agent: &str) -> Option<String> {
    if user_agent.trim().is_empty() {
        return None;
    }
    let info = parse_user_agent(user_agent);
    let known = !(info.browser == "Unknown" && info.os == "Unknown");
    (known && !info.device_name.trim().is_empty()).then_some(info.device_name)
}

fn location_of(city: Option<&str>, country: Option<&str>) -> Option<String> {
    let clean = |v: Option<&str>| {
        v.map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    match (clean(city), clean(country)) {
        (Some(city), Some(country)) => Some(format!("{city}, {country}")),
        (None, Some(country)) => Some(country),
        (Some(city), None) => Some(city),
        (None, None) => None,
    }
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AccountActivityResponse {
    pub events: Vec<ActivityEvent>,
    /// Events in this page.
    pub total: usize,
    /// Pass as `before` for the next page; absent on the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<DateTime<Utc>>,
}

/// GET /account/activity — Security activity timeline
#[utoipa::path(
    get,
    path = "/account/activity",
    tag = "Account",
    operation_id = "get_account_activity",
    params(ActivityQuery),
    responses(
        (status = 200, description = "Success", body = AccountActivityResponse),
        (status = 401, description = "Refused", body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn get_account_activity(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Query(query): Query<ActivityQuery>,
) -> Result<Json<AccountActivityResponse>, ApiError> {
    let limit = query.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    // One more than a page from each source tells whether another page exists.
    let audit_logs = state
        .storage
        .audit()
        .get_user_audit_logs_page(user_id, query.before, limit + 1)
        .await?;
    let login_history = state
        .storage
        .audit()
        .get_user_login_history_page(user_id, query.before, limit + 1)
        .await?;

    let mut events: Vec<ActivityEvent> = Vec::new();

    // Convert audit logs to activity events
    for log in audit_logs {
        let (desc, icon, severity) = describe_audit_action(&log.action);
        let device = device_of(&log.user_agent);
        events.push(ActivityEvent {
            id: log.id.to_string(),
            event_type: format!("{:?}", log.action).to_lowercase(),
            description: desc.to_string(),
            ip_address: log.ip_address,
            user_agent: log.user_agent,
            timestamp: log.timestamp,
            details: log.details,
            icon: icon.to_string(),
            severity: severity.to_string(),
            location: None,
            device,
        });
    }

    // Convert login attempts to activity events
    for attempt in login_history {
        let (desc, icon, severity) = if attempt.success {
            ("Successful sign-in".to_string(), "🔓", "info")
        } else {
            let reason = attempt
                .failure_reason
                .map(|r| format!("{:?}", r).to_lowercase())
                .unwrap_or_else(|| "unknown".to_string());
            (
                format!("Failed sign-in attempt ({})", reason),
                "⚠️",
                "warning",
            )
        };

        let mut details = None;
        if let Some(method) = attempt.two_factor_used {
            details = Some(format!("2FA method: {:?}", method).to_lowercase());
        }

        let location = location_of(
            attempt.city.as_deref(),
            attempt
                .country
                .as_deref()
                .or(attempt.country_code.as_deref()),
        );
        let device = device_of(&attempt.user_agent);
        events.push(ActivityEvent {
            id: attempt.id.to_string(),
            event_type: if attempt.success {
                "login_success".to_string()
            } else {
                "login_failure".to_string()
            },
            description: desc,
            ip_address: attempt.ip_address,
            user_agent: attempt.user_agent,
            timestamp: attempt.timestamp,
            details,
            icon: icon.to_string(),
            severity: severity.to_string(),
            location,
            device,
        });
    }

    // Sort by timestamp descending
    events.sort_by_key(|event| std::cmp::Reverse(event.timestamp));

    let next_cursor = if events.len() > limit {
        events.truncate(limit);
        events.last().map(|e| e.timestamp)
    } else {
        None
    };
    let total = events.len();

    Ok(Json(AccountActivityResponse {
        events,
        total,
        next_cursor,
    }))
}

fn describe_audit_action(
    action: &lullaby_common::AuditAction,
) -> (&'static str, &'static str, &'static str) {
    use lullaby_common::AuditAction;
    match action {
        AuditAction::Login => ("Signed in", "🔓", "info"),
        AuditAction::Logout => ("Signed out", "🔒", "info"),
        AuditAction::LogoutAll => ("Signed out of all devices", "🔒", "warning"),
        AuditAction::PasswordChanged => ("Password changed", "🔑", "critical"),
        AuditAction::PasswordResetRequested => ("Password reset requested", "📧", "warning"),
        AuditAction::PasswordResetCompleted => ("Password reset completed", "🔑", "critical"),
        AuditAction::EmailVerificationSent => ("Verification email sent", "📧", "info"),
        AuditAction::EmailVerified => ("Email verified", "✅", "info"),
        AuditAction::TotpEnabled => ("Two-factor authentication enabled", "🛡️", "critical"),
        AuditAction::TotpDisabled => ("Two-factor authentication disabled", "⚠️", "critical"),
        AuditAction::PasskeyAdded => ("Passkey added", "🔐", "critical"),
        AuditAction::PasskeyRemoved => ("Passkey removed", "⚠️", "critical"),
        AuditAction::BackupCodesRegenerated => ("Backup codes regenerated", "🔄", "warning"),
        AuditAction::ProfileUpdated => ("Profile updated", "👤", "info"),
        AuditAction::EmailChanged => ("Email address changed", "📧", "critical"),
        AuditAction::PhoneChanged => ("Phone number changed", "📱", "critical"),
        AuditAction::AvatarChanged => ("Profile picture changed", "🖼️", "info"),
        AuditAction::SessionRevoked => ("Session revoked", "🔒", "warning"),
        AuditAction::AppRevoked => ("App access revoked", "🚫", "warning"),
        AuditAction::AccountDeleted => ("Account deleted", "🗑️", "critical"),
        AuditAction::DataExported => ("Account data exported", "📦", "info"),
        AuditAction::AccountSuspended => ("Account suspended", "🚫", "critical"),
        AuditAction::AccountReactivated => ("Account reactivated", "✅", "info"),
        AuditAction::RoleChanged => ("Account role changed", "👑", "critical"),
        AuditAction::SignInExperienceUpdated => ("Sign-in experience updated", "⚙️", "critical"),
        AuditAction::OrganizationMfaRequiredChanged => {
            ("Organization MFA requirement changed", "🛡️", "critical")
        }
        AuditAction::AdminUserViewed => ("Admin viewed account", "👁️", "info"),
        AuditAction::AdminImpersonation => ("Admin impersonated account", "🎭", "critical"),
        AuditAction::SuspiciousLogin => ("Suspicious login detected", "⚠️", "warning"),
        AuditAction::LoginFailed => ("Failed sign-in attempt", "❌", "warning"),
        AuditAction::AccountCreated => ("Account created", "🆕", "info"),
        AuditAction::AccountMergeInitiated => ("Account merge initiated", "🔗", "warning"),
        AuditAction::AccountMergeCompleted => ("Account merge completed", "🔗", "critical"),
        AuditAction::OtpVerified => ("OTP verified", "✅", "info"),
        AuditAction::OtpFailed => ("OTP verification failed", "❌", "warning"),
        AuditAction::BackupCodeUsed => ("Backup code used", "🔑", "warning"),
        AuditAction::MfaFailed => ("MFA verification failed", "❌", "warning"),
        AuditAction::TokenIssued => ("Token issued", "🎫", "info"),
        AuditAction::TokenRevoked => ("Token revoked", "🚫", "info"),
        AuditAction::ConsentGranted => ("OAuth consent granted", "✅", "info"),
        AuditAction::OAuthClientCreated => ("OAuth client created", "🆕", "info"),
        AuditAction::OAuthClientDeleted => ("OAuth client deleted", "🗑️", "warning"),
        AuditAction::OAuthClientSecretRotated => ("OAuth client secret rotated", "🔄", "warning"),
        AuditAction::OAuthClientDynamicRegistered => {
            ("OAuth client dynamically registered", "🆕", "info")
        }
        AuditAction::DeviceTrusted => ("Device trusted", "📱", "info"),
        AuditAction::DeviceRemoved => ("Trusted device removed", "📱", "warning"),
        AuditAction::DeviceAuthorized => ("Device authorized", "📱", "info"),
        AuditAction::ApiKeyCreated => ("API key created", "🔑", "info"),
        AuditAction::ApiKeyRevoked => ("API key revoked", "🚫", "warning"),
        AuditAction::OrgSwitched => ("Organization context switched", "🏢", "info"),
        AuditAction::GroupCreated => ("Group created", "👥", "info"),
        AuditAction::GroupDeleted => ("Group deleted", "🗑️", "warning"),
        AuditAction::GroupMemberAdded => ("Group member added", "👥", "info"),
        AuditAction::GroupMemberRemoved => ("Group member removed", "👥", "warning"),
        AuditAction::OrganizationChildCreated => ("Child organization created", "🏢", "info"),
        AuditAction::OrganizationMemberRolesChanged => {
            ("Organization member roles changed", "👑", "warning")
        }
        AuditAction::OrganizationInvitationCreated => {
            ("Organization invitation created", "✉️", "info")
        }
        AuditAction::OrganizationInvitationAccepted => {
            ("Organization invitation accepted", "✅", "info")
        }
        AuditAction::OrganizationInvitationRevoked => {
            ("Organization invitation revoked", "🚫", "warning")
        }
        AuditAction::OrganizationJitChanged => {
            ("Organization auto-join settings changed", "⚙️", "warning")
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{http::Method, http::StatusCode, routing::get, Extension, Router};
    use lullaby_common::config::DatabaseConfig;
    use lullaby_storage::Storage;
    use uuid::Uuid;

    use super::get_account_activity;
    use crate::test_support::{request, test_state};

    /// Mounts the handler directly (the auth middleware would itself fail on the
    /// unreachable database before the handler runs) and points storage at a
    /// closed port, so this runs the same with or without LULLABY_TEST_DATABASE_URL.
    #[tokio::test]
    async fn storage_failure_is_a_redacted_500() {
        let mut state = test_state().await;
        let lazy = DatabaseConfig {
            max_connections: 1,
            acquire_timeout_secs: 2,
            ..Default::default()
        };
        state.storage = Arc::new(
            Storage::connect_lazy(
                "postgres://lullaby:s3cret@127.0.0.1:1/lullaby_test_none",
                &lazy,
            )
            .expect("lazy storage"),
        );

        let app = Router::new()
            .route("/account/activity", get(get_account_activity))
            .layer(Extension(Uuid::new_v4()))
            .with_state(state);

        let res = request(&app, Method::GET, "/account/activity").await;

        assert_eq!(res.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(res.content_type().starts_with("application/json"));
        assert_eq!(
            res.json(),
            serde_json::json!({ "error": "internal_error", "message": "Internal error" })
        );
        let text = res.text().to_lowercase();
        for leak in [
            "sql",
            "database",
            "connect",
            "127.0.0.1",
            "s3cret",
            "lullaby_test",
        ] {
            assert!(!text.contains(leak), "body leaked {leak:?}: {text}");
        }
    }
}

#[cfg(test)]
mod paging_tests {
    //! Paging is DB-backed (skipped without `LULLABY_TEST_DATABASE_URL`).

    use axum::http::{Method, StatusCode};
    use chrono::Duration;
    use lullaby_common::{AuditAction, AuditLog, LoginAttempt, UserRole, UserStatus};

    use super::*;
    use crate::middleware::suspension_tests::{call, make_user, session_token};
    use crate::test_support::{app_for, test_database_url, test_state};

    #[test]
    fn location_and_device_are_readable_or_absent() {
        assert_eq!(
            location_of(Some("Pune"), Some("India")).as_deref(),
            Some("Pune, India")
        );
        assert_eq!(location_of(None, Some("IN")).as_deref(), Some("IN"));
        assert_eq!(location_of(Some(" "), None), None);
        assert!(device_of("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15").is_some());
        assert_eq!(device_of(""), None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn pages_walk_back_without_gaps_or_repeats() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let user = make_user(&state, UserStatus::Active, UserRole::User).await;
        let (token, _sid) = session_token(&state, &user).await;
        let now = Utc::now();
        // Five audit rows and four sign-ins, interleaved a minute apart.
        for i in 0..5i64 {
            let mut log = AuditLog::new(user.id, AuditAction::ProfileUpdated);
            log.timestamp = now - Duration::minutes(2 * i);
            state.storage.audit().record_audit(&log).await.unwrap();
        }
        for i in 0..4i64 {
            let mut attempt = LoginAttempt::success(
                user.id,
                &user.email,
                "198.51.100.9",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15",
            );
            attempt.timestamp = now - Duration::minutes(2 * i + 1);
            attempt.city = Some("Pune".into());
            attempt.country = Some("India".into());
            state.storage.audit().record_login(&attempt).await.unwrap();
        }
        let app = app_for(state.clone()).await;

        let mut seen = Vec::new();
        let mut uri = "/account/activity?limit=4".to_string();
        let mut pages = 0;
        loop {
            let res = call(&app, Method::GET, &uri, &token, None).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            let body = res.json();
            let events = body["events"].as_array().unwrap().clone();
            assert!(events.len() <= 4);
            for e in &events {
                seen.push(e["id"].as_str().unwrap().to_string());
            }
            pages += 1;
            match body["next_cursor"].as_str() {
                Some(cursor) => {
                    uri = format!(
                        "/account/activity?limit=4&before={}",
                        urlencoding::encode(cursor)
                    )
                }
                None => break,
            }
            assert!(pages < 10, "paging did not end");
        }
        let mut unique = seen.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), seen.len(), "an event repeated across pages");
        assert!(seen.len() >= 9, "events were lost: {}", seen.len());

        let res = call(&app, Method::GET, "/account/activity", &token, None).await;
        let first_sign_in = res.json()["events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["event_type"] == "login_success")
            .cloned()
            .unwrap();
        assert_eq!(first_sign_in["location"], "Pune, India");
        assert!(first_sign_in["device"].as_str().is_some());
        let _ = state.storage.users().delete(user.id).await;
    }
}
