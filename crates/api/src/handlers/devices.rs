//! Trusted devices — remember devices to skip 2FA

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ApiError, ErrorCode};
use crate::AppState;
use lullaby_storage::parse_user_agent;

const TRUSTED_DEVICE_PREFIX: &str = "trusted_device:";
const USER_DEVICES_PREFIX: &str = "user_devices:";
/// Trusted devices last 30 days
const TRUSTED_DEVICE_TTL_DAYS: i64 = 30;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedDevice {
    pub id: String,
    pub user_id: Uuid,
    pub device_fingerprint: String,
    pub device_name: String,
    pub browser: String,
    pub os: String,
    pub ip_address: String,
    pub trusted_at: DateTime<Utc>,
    pub last_used: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TrustedDeviceResponse {
    pub id: String,
    pub device_name: String,
    pub browser: String,
    pub os: String,
    pub ip_address: String,
    pub trusted_at: DateTime<Utc>,
    pub last_used: DateTime<Utc>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TrustedDevicesListResponse {
    pub devices: Vec<TrustedDeviceResponse>,
}

/// GET /account/devices — List trusted devices
#[utoipa::path(
    get,
    path = "/account/devices",
    tag = "Account",
    operation_id = "get_trusted_devices",
    responses(
        (status = 200, description = "Success", body = TrustedDevicesListResponse),
        (status = 401, body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn get_trusted_devices(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<TrustedDevicesListResponse>, ApiError> {
    let devices = list_user_devices(&state, user_id).await?;

    let now = Utc::now();
    let active: Vec<TrustedDeviceResponse> = devices
        .into_iter()
        .filter(|d| d.expires_at > now)
        .map(|d| TrustedDeviceResponse {
            id: d.id,
            device_name: d.device_name,
            browser: d.browser,
            os: d.os,
            ip_address: d.ip_address,
            trusted_at: d.trusted_at,
            last_used: d.last_used,
        })
        .collect();

    Ok(Json(TrustedDevicesListResponse { devices: active }))
}

/// DELETE /account/devices/:device_id — Remove a trusted device
#[utoipa::path(
    delete,
    path = "/account/devices/{device_id}",
    tag = "Account",
    operation_id = "remove_trusted_device",
    params(("device_id" = String, Path)),
    responses(
        (status = 204, description = "Success"),
        (status = 403, description = "Forbidden", body = crate::openapi::ErrorBody),
        (status = 401, body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn remove_trusted_device(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path(device_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let key = format!("{}{}", TRUSTED_DEVICE_PREFIX, device_id);

    // Verify device belongs to user
    if let Ok(Some(data)) = state.storage.sessions().get_temp(&key).await {
        if let Ok(device) = serde_json::from_str::<TrustedDevice>(&data) {
            if device.user_id != user_id {
                return Err(ApiError::from_code(
                    ErrorCode::NotYourDevice,
                    "Not your device",
                ));
            }
        }
    }

    let _ = state.storage.sessions().delete_temp(&key).await;
    remove_device_from_user_list(&state, user_id, &device_id).await;

    // Audit: device removed
    let audit = lullaby_common::AuditLog::new(user_id, lullaby_common::AuditAction::DeviceRemoved)
        .with_details(&format!("device_id={}", device_id));
    let _ = state.storage.audit().record_audit(&audit).await;

    Ok(StatusCode::NO_CONTENT)
}

/// POST /account/devices/revoke-all — Remove all trusted devices
#[utoipa::path(
    post,
    path = "/account/devices/revoke-all",
    tag = "Account",
    operation_id = "revoke_all_trusted_devices",
    responses(
        (status = 200, description = "How many devices were removed", body = crate::openapi::RevokedCountResponse),
        (status = 401, body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn revoke_all_trusted_devices(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let count = clear_trusted_devices(&state, user_id).await?;

    // Audit: all devices removed
    let audit = lullaby_common::AuditLog::new(user_id, lullaby_common::AuditAction::DeviceRemoved)
        .with_details(&format!("revoked_all, count={}", count));
    let _ = state.storage.audit().record_audit(&audit).await;

    Ok(Json(serde_json::json!({ "revoked_count": count })))
}

/// Forget every trusted device of `user_id` (a trusted device skips the second factor at sign-in);
/// returns how many there were.
pub(crate) async fn clear_trusted_devices(
    state: &AppState,
    user_id: Uuid,
) -> Result<usize, ApiError> {
    let devices = list_user_devices(state, user_id).await?;

    let count = devices.len();
    for device in devices {
        let key = format!("{}{}", TRUSTED_DEVICE_PREFIX, device.id);
        let _ = state.storage.sessions().delete_temp(&key).await;
    }

    // Clear user device list
    let list_key = format!("{}{}", USER_DEVICES_PREFIX, user_id);
    let _ = state.storage.sessions().delete_temp(&list_key).await;
    Ok(count)
}

// ==================== Internal helpers (used by login handler) ====================

/// Check if a device is trusted for a user (called during login to skip MFA)
pub async fn is_device_trusted(state: &AppState, user_id: Uuid, fingerprint: &str) -> bool {
    let devices = list_user_devices(state, user_id).await.unwrap_or_default();
    let now = Utc::now();

    devices
        .iter()
        .any(|d| d.device_fingerprint == fingerprint && d.expires_at > now)
}

/// Trust a device after successful MFA (called after MFA verification)
pub async fn trust_device(
    state: &AppState,
    user_id: Uuid,
    fingerprint: &str,
    user_agent: &str,
    ip: &str,
) {
    let device_info = parse_user_agent(user_agent);
    let now = Utc::now();
    let device_id = Uuid::new_v4().to_string();

    let device = TrustedDevice {
        id: device_id.clone(),
        user_id,
        device_fingerprint: fingerprint.to_string(),
        device_name: device_info.device_name,
        browser: device_info.browser,
        os: device_info.os,
        ip_address: ip.to_string(),
        trusted_at: now,
        last_used: now,
        expires_at: now + Duration::days(TRUSTED_DEVICE_TTL_DAYS),
    };

    let key = format!("{}{}", TRUSTED_DEVICE_PREFIX, device_id);
    if let Ok(json) = serde_json::to_string(&device) {
        let _ = state
            .storage
            .sessions()
            .store_temp(&key, &json, (TRUSTED_DEVICE_TTL_DAYS * 86400) as u64)
            .await;
    }

    add_device_to_user_list(state, user_id, &device_id).await;
}

/// Update last_used on a trusted device
pub async fn touch_trusted_device(state: &AppState, user_id: Uuid, fingerprint: &str) {
    let devices = list_user_devices(state, user_id).await.unwrap_or_default();
    let now = Utc::now();

    for mut device in devices {
        if device.device_fingerprint == fingerprint && device.expires_at > now {
            device.last_used = now;
            let key = format!("{}{}", TRUSTED_DEVICE_PREFIX, device.id);
            if let Ok(json) = serde_json::to_string(&device) {
                let remaining = (device.expires_at - now).num_seconds().max(0) as u64;
                let _ = state
                    .storage
                    .sessions()
                    .store_temp(&key, &json, remaining)
                    .await;
            }
            break;
        }
    }
}

pub(crate) async fn list_user_devices(
    state: &AppState,
    user_id: Uuid,
) -> lullaby_common::Result<Vec<TrustedDevice>> {
    let list_key = format!("{}{}", USER_DEVICES_PREFIX, user_id);

    let device_ids: Vec<String> = state
        .storage
        .sessions()
        .get_temp(&list_key)
        .await?
        .and_then(|data| serde_json::from_str(&data).ok())
        .unwrap_or_default();

    let mut devices = Vec::new();
    for id in device_ids {
        let key = format!("{}{}", TRUSTED_DEVICE_PREFIX, id);
        if let Ok(Some(data)) = state.storage.sessions().get_temp(&key).await {
            if let Ok(device) = serde_json::from_str::<TrustedDevice>(&data) {
                devices.push(device);
            }
        }
    }

    Ok(devices)
}

async fn add_device_to_user_list(state: &AppState, user_id: Uuid, device_id: &str) {
    let list_key = format!("{}{}", USER_DEVICES_PREFIX, user_id);

    let mut ids: Vec<String> = state
        .storage
        .sessions()
        .get_temp(&list_key)
        .await
        .ok()
        .flatten()
        .and_then(|data| serde_json::from_str(&data).ok())
        .unwrap_or_default();

    ids.push(device_id.to_string());

    // Keep max 20 devices
    if ids.len() > 20 {
        ids = ids.split_off(ids.len() - 20);
    }

    if let Ok(json) = serde_json::to_string(&ids) {
        let _ = state
            .storage
            .sessions()
            .store_temp(&list_key, &json, (TRUSTED_DEVICE_TTL_DAYS * 86400) as u64)
            .await;
    }
}

async fn remove_device_from_user_list(state: &AppState, user_id: Uuid, device_id: &str) {
    let list_key = format!("{}{}", USER_DEVICES_PREFIX, user_id);

    let mut ids: Vec<String> = state
        .storage
        .sessions()
        .get_temp(&list_key)
        .await
        .ok()
        .flatten()
        .and_then(|data| serde_json::from_str(&data).ok())
        .unwrap_or_default();

    ids.retain(|id| id != device_id);

    if let Ok(json) = serde_json::to_string(&ids) {
        let _ = state
            .storage
            .sessions()
            .store_temp(&list_key, &json, (TRUSTED_DEVICE_TTL_DAYS * 86400) as u64)
            .await;
    }
}

// Local parse_user_agent removed — now uses lullaby_storage::parse_user_agent
// which handles native app HTTP clients (okhttp, Expo Go, CFNetwork) and standard browsers.
