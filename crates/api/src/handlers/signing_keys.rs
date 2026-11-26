//! Signing-key console routes (Wave 4, K4; design Item 1, "Routes"). All three are under
//! `/admin` (`admin_middleware`, the browser session). Reading needs the console Admin role;
//! rotating and revoking need Owner and a step-up proof (D18: they decide who can mint tokens).
//!
//! - `GET  /admin/signing-keys`: every key's state and age, never key material.
//! - `POST /admin/signing-keys/rotate`: generates a key (on the blocking pool), seals it and
//!   publishes it `pending`; it signs 30 minutes later, when the promotion task finds it due.
//!   There is no "activate now": that would sign tokens with a key some verifiers have not
//!   fetched. `409 rotation_in_progress` while one is pending.
//! - `POST /admin/signing-keys/:kid/revoke` `{reason, replace}`: wipes the private half. Revoking
//!   the active key needs `replace`: the published pending key becomes active, or, with none, a new
//!   key is generated and activated at once (the emergency path: a verifier that fetched its JWKS
//!   in the last 30 seconds refuses the new `kid` until its window ends). Without `replace` it is
//!   `409 no_signing_key_left`. On production it is `409 revocation_not_enabled` until
//!   `SIGNING_KEY_REVOKE_ENABLED=1` (D19).
//!
//! Without `SECRETS_MASTER_KEYS` the table is not used and both writes answer
//! `409 secrets_master_key_required`. Every write is audited (`SigningKey.*`) with the admin as
//! actor and the `kid` as target; no event or answer carries a key. The instance that handled a
//! write reloads its own ring before it answers; the others follow by notification or poll.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use treato_auth_core::key_lifecycle::new_sealed_key;
use treato_common::audit::{key as audit_key, AuditActor, AuditEvent, AuditTarget};
use treato_storage::signing_keys::{
    KeyStatus, RevokeError, RevokeRequest, RotateError, SigningKeyRow, MAX_REVOKE_REASON_CHARS,
    PENDING_DELAY,
};
use uuid::Uuid;

use super::console_audit;
use crate::error::ApiError;
use crate::AppState;

/// The console warns when the active key is older than this (Q6: rotation is manual).
const AGE_WARNING_DAYS: i64 = 180;

fn coded(status: StatusCode, code: &'static str, message: &str) -> ApiError {
    ApiError::coded(status, code, message)
}

/// One key as the console sees it. No key material, sealed or not.
#[derive(Debug, Serialize)]
pub struct KeyView {
    pub kid: String,
    /// `pending`, `active`, `retired`, `expired`, `revoked` (or `unknown`, a value this build
    /// does not recognise, never trusted).
    pub status: &'static str,
    /// Whole days since the row was created (for the first key, since it was imported into the
    /// table).
    pub age_days: i64,
    pub created_at: DateTime<Utc>,
    pub created_by: Option<Uuid>,
    pub activate_at: Option<DateTime<Utc>>,
    pub activated_at: Option<DateTime<Utc>>,
    pub retired_at: Option<DateTime<Utc>>,
    pub verify_until: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoked_reason: Option<String>,
}

impl KeyView {
    fn of(row: &SigningKeyRow, now: DateTime<Utc>) -> Self {
        Self {
            kid: row.kid.clone(),
            status: row.status.map_or("unknown", KeyStatus::as_str),
            age_days: (now - row.created_at).num_days().max(0),
            created_at: row.created_at,
            created_by: row.created_by,
            activate_at: row.activate_at,
            activated_at: row.activated_at,
            retired_at: row.retired_at,
            verify_until: row.verify_until,
            revoked_at: row.revoked_at,
            revoked_reason: row.revoked_reason.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ListResponse {
    /// The active key first, then pending, retired and the rest.
    pub keys: Vec<KeyView>,
    /// `false` without `SECRETS_MASTER_KEYS`: rotate and revoke answer 409.
    pub rotation_available: bool,
    /// `false` on production until `SIGNING_KEY_REVOKE_ENABLED=1` (D19).
    pub revoke_enabled: bool,
    /// The console warns about an active key older than this many days.
    pub age_warning_days: i64,
    /// How long a new key is published before it signs.
    pub activation_delay_secs: u64,
}

/// GET /admin/signing-keys
pub async fn list_signing_keys(
    State(state): State<AppState>,
    Extension(_admin): Extension<Uuid>,
) -> Result<Json<ListResponse>, ApiError> {
    let now = Utc::now();
    let rows = state.storage.signing_keys().list().await?;
    Ok(Json(ListResponse {
        keys: rows.iter().map(|r| KeyView::of(r, now)).collect(),
        rotation_available: state.storage.secret_box().is_enabled(),
        revoke_enabled: state.config.deployment.revoke_allowed(),
        age_warning_days: AGE_WARNING_DAYS,
        activation_delay_secs: PENDING_DELAY.as_secs(),
    }))
}

fn require_master_key(state: &AppState) -> Result<(), ApiError> {
    if state.storage.secret_box().is_enabled() {
        Ok(())
    } else {
        Err(coded(
            StatusCode::CONFLICT,
            "secrets_master_key_required",
            "SECRETS_MASTER_KEYS is not set: signing keys are stored only when they can be sealed",
        ))
    }
}

fn in_progress() -> ApiError {
    coded(
        StatusCode::CONFLICT,
        "rotation_in_progress",
        "A new signing key is already waiting to become active",
    )
}

/// Write `event` with the request's context; the change is already committed.
async fn audit(state: &AppState, headers: &HeaderMap, event: AuditEvent) {
    console_audit::record(state, console_audit::with_request(event, headers)).await;
}

fn event(key: &str, admin: Uuid, kid: &str, metadata: serde_json::Value) -> AuditEvent {
    AuditEvent::new(key)
        .actor(AuditActor::admin(admin))
        .target(AuditTarget::new("signing_key", kid))
        .metadata(metadata)
}

/// This instance's ring follows its own write at once; the others follow by notification.
async fn reload_ring(state: &AppState) {
    if let Err(e) = state.key_ring.reload().await {
        tracing::warn!(error = %e, "Key ring: reload after a signing key change failed");
    }
}

/// POST /admin/signing-keys/rotate
pub async fn rotate_signing_key(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
) -> Result<Json<KeyView>, ApiError> {
    require_master_key(&state)?;
    let store = state.storage.signing_keys();
    // Refuse before the seconds of key generation when a rotation is plainly under way; the
    // store re-checks under its lock.
    if store
        .list()
        .await?
        .iter()
        .any(|r| r.status == Some(KeyStatus::Pending))
    {
        return Err(in_progress());
    }
    let key = new_sealed_key(state.storage.secret_box())
        .await
        .map_err(ApiError::internal_from)?;
    match store.rotate(&key, Some(admin), PENDING_DELAY).await {
        Ok(()) => {}
        Err(RotateError::InProgress) => return Err(in_progress()),
        Err(RotateError::KeyExists) => {
            return Err(ApiError::internal_from(
                "a generated signing key id clashed",
            ))
        }
        Err(RotateError::Storage(e)) => return Err(ApiError::internal_from(e)),
    }
    let row = store
        .list()
        .await?
        .into_iter()
        .find(|r| r.kid == key.kid)
        .ok_or_else(ApiError::internal)?;
    audit(
        &state,
        &headers,
        event(
            audit_key::SIGNING_KEY_CREATED,
            admin,
            &key.kid,
            serde_json::json!({ "status": "pending", "activate_at": row.activate_at }),
        ),
    )
    .await;
    reload_ring(&state).await;
    tracing::info!(user_id = %admin, kid = %key.kid, "Signing key rotation started");
    Ok(Json(KeyView::of(&row, Utc::now())))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeBody {
    pub reason: String,
    #[serde(default)]
    pub replace: bool,
}

#[derive(Debug, Serialize)]
pub struct RevokeResponse {
    pub revoked: String,
    /// The key that became active in its place (`replace` on the active key).
    pub activated: Option<String>,
    /// No key was pending, so a new one was generated and activated at once.
    pub replacement_generated: bool,
}

fn valid_kid(kid: &str) -> bool {
    kid.len() == 16 && kid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// POST /admin/signing-keys/:kid/revoke
pub async fn revoke_signing_key(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    Path(kid): Path<String>,
    headers: HeaderMap,
    Json(body): Json<RevokeBody>,
) -> Result<Json<RevokeResponse>, ApiError> {
    // D19: until verifiers drop a key that leaves the JWKS, a production revoke would look done
    // and not be.
    if !state.config.deployment.revoke_allowed() {
        return Err(coded(
            StatusCode::CONFLICT,
            "revocation_not_enabled",
            "Revoking a signing key is not enabled on production yet",
        ));
    }
    let reason = body.reason.trim();
    if !valid_kid(&kid) {
        return Err(ApiError::bad_request("invalid_kid", "Not a signing key id").into_coded());
    }
    if reason.is_empty() || reason.chars().count() > MAX_REVOKE_REASON_CHARS {
        return Err(ApiError::bad_request(
            "invalid_reason",
            "Give a reason of 1 to 500 characters",
        )
        .into_coded());
    }
    require_master_key(&state)?;

    let store = state.storage.signing_keys();
    // A replacement is generated only when it can be needed: the key is active, `replace` is set
    // and nothing is pending (a pending key is already published, so verifiers know it).
    let rows = store.list().await?;
    let target_active = rows
        .iter()
        .any(|r| r.kid == kid && r.status == Some(KeyStatus::Active));
    let pending = rows.iter().any(|r| r.status == Some(KeyStatus::Pending));
    let replacement = if body.replace && target_active && !pending {
        Some(
            new_sealed_key(state.storage.secret_box())
                .await
                .map_err(ApiError::internal_from)?,
        )
    } else {
        None
    };
    let request = RevokeRequest {
        kid: &kid,
        reason,
        replace: body.replace,
        replacement: replacement.as_ref(),
        actor: Some(admin),
    };
    let done = match store.revoke(&request).await {
        Ok(done) => done,
        Err(RevokeError::NotFound) => {
            return Err(
                ApiError::not_found("signing_key_not_found", "No such signing key").into_coded(),
            )
        }
        Err(RevokeError::NotRevocable) => {
            return Err(coded(
                StatusCode::CONFLICT,
                "signing_key_not_revocable",
                "That key is already expired or revoked",
            ))
        }
        Err(RevokeError::LastActiveKey) => {
            return Err(coded(
                StatusCode::CONFLICT,
                "no_signing_key_left",
                "Revoking the active key needs a replacement: ask for one with replace",
            ))
        }
        Err(RevokeError::ReplacementMissing) => {
            // The pending key disappeared between the read and the lock: nothing changed.
            return Err(coded(
                StatusCode::CONFLICT,
                "signing_key_state_changed",
                "The signing keys changed while this ran; read them again and retry",
            ));
        }
        Err(RevokeError::Storage(e)) => return Err(ApiError::internal_from(e)),
    };

    audit(
        &state,
        &headers,
        event(
            audit_key::SIGNING_KEY_REVOKED,
            admin,
            &done.revoked,
            serde_json::json!({
                "reason": reason,
                "replace": body.replace,
                "activated": done.activated,
            }),
        ),
    )
    .await;
    if let Some(kid) = &done.activated {
        if done.replacement_inserted {
            audit(
                &state,
                &headers,
                event(
                    audit_key::SIGNING_KEY_CREATED,
                    admin,
                    kid,
                    serde_json::json!({ "status": "active", "via": "revoke_replace" }),
                ),
            )
            .await;
        }
        audit(
            &state,
            &headers,
            event(
                audit_key::SIGNING_KEY_ACTIVATED,
                admin,
                kid,
                serde_json::json!({ "status": "active", "via": "revoke_replace" }),
            ),
        )
        .await;
    }
    reload_ring(&state).await;
    tracing::warn!(user_id = %admin, kid = %done.revoked, activated = ?done.activated, "Signing key revoked");
    Ok(Json(RevokeResponse {
        revoked: done.revoked,
        activated: done.activated,
        replacement_generated: done.replacement_inserted,
    }))
}
