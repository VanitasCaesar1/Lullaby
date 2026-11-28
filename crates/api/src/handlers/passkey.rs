//! Passkey/WebAuthn handlers

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use chrono::Utc;
use lullaby_core::{RegistrationState, StoredPasskey};
use lullaby_storage::{NewPasskey, StoredPasskeyRow};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ApiError, ErrorCode};
use crate::AppState;

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct PasskeyStartResponse {
    pub challenge: serde_json::Value,
    pub session_id: String,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct PasskeyFinishRequest {
    pub session_id: String,
    pub name: String,
    pub credential: serde_json::Value,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct PasskeyInfo {
    pub id: String,
    pub name: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    /// `ios`, `android` or `web` when enrollment reported one (additive).
    pub platform: Option<String>,
    /// Authenticator model id as lowercase hex, when known (additive; omitted otherwise).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aaguid: Option<String>,
}

impl From<&StoredPasskeyRow> for PasskeyInfo {
    fn from(row: &StoredPasskeyRow) -> Self {
        Self {
            id: row.id.to_string(),
            name: row.name.clone(),
            created_at: row.created_at.timestamp(),
            last_used_at: row.last_used_at.map(|t| t.timestamp()),
            platform: row.platform.clone(),
            aaguid: row
                .aaguid
                .as_deref()
                .filter(|bytes| !bytes.is_empty())
                .map(hex_lower),
        }
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct PasskeyListResponse {
    pub passkeys: Vec<PasskeyInfo>,
}

// ── Passkey store <-> StoredPasskey ─────────────────────────────────
//
// `lullaby-storage` does not know webauthn-rs, so the store keeps the serialized
// `Passkey` as JSON. These helpers convert at the handler boundary.

/// Rebuild the `StoredPasskey` the WebAuthn service works with from a table row.
/// `StoredPasskey::id` is the row id. A row whose JSON no longer parses is
/// skipped (and logged by id), as the JSONB readers did.
pub(crate) fn stored_from_row(row: &StoredPasskeyRow) -> Option<StoredPasskey> {
    let credential = match serde_json::from_value(row.passkey.clone()) {
        Ok(credential) => credential,
        Err(e) => {
            tracing::warn!(passkey_id = %row.id, error = %e, "Stored passkey did not parse");
            return None;
        }
    };
    Some(StoredPasskey {
        id: row.id.to_string(),
        name: row.name.clone(),
        credential,
        created_at: row.created_at.timestamp(),
        last_used_at: row.last_used_at.map(|t| t.timestamp()),
    })
}

/// All usable passkeys of a user, oldest first.
pub(crate) async fn load_stored_passkeys(
    state: &AppState,
    user_id: Uuid,
) -> Result<Vec<StoredPasskey>, lullaby_common::Error> {
    let rows = state.storage.passkeys().list_for_user(user_id).await?;
    Ok(rows.iter().filter_map(stored_from_row).collect())
}

/// The passkeys of a user that may sign them in: [`load_stored_passkeys`] without any passkey
/// enrolled in an SSO-bound session (`enrolled_sso_org_id` set, design §A.5 and §A.9). Such a
/// passkey is the IdP's doing, not the person's, so it never signs in, for any client.
pub(crate) async fn load_sign_in_passkeys(
    state: &AppState,
    user_id: Uuid,
) -> Result<Vec<StoredPasskey>, lullaby_common::Error> {
    let rows = state.storage.passkeys().list_for_user(user_id).await?;
    Ok(rows
        .iter()
        .filter(|row| row.enrolled_sso_org_id.is_none())
        .filter_map(stored_from_row)
        .collect())
}

/// `(user_verified, backup_eligible, backup_state)` from a serialized `Passkey`.
fn passkey_flags(passkey: &serde_json::Value) -> (bool, bool, bool) {
    let flag = |name: &str| {
        passkey
            .get("cred")
            .and_then(|cred| cred.get(name))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
    };
    (
        flag("user_verified"),
        flag("backup_eligible"),
        flag("backup_state"),
    )
}

/// Row to insert for a freshly registered passkey. `platform` is `None` until
/// native enrollment reports one.
pub(crate) fn new_passkey_from_stored(
    stored: &StoredPasskey,
    platform: Option<String>,
) -> Result<NewPasskey, lullaby_common::Error> {
    let id = Uuid::parse_str(&stored.id)
        .map_err(|e| lullaby_common::Error::Internal(format!("Passkey id is not a UUID: {e}")))?;
    let passkey = serde_json::to_value(&stored.credential)?;
    let (user_verified, backup_eligible, backup_state) = passkey_flags(&passkey);
    let transports = passkey
        .get("cred")
        .and_then(|cred| cred.get("transports"))
        .filter(|value| !value.is_null())
        .cloned();
    Ok(NewPasskey {
        id,
        credential_id: stored.credential.cred_id().to_vec(),
        name: stored.name.clone(),
        passkey,
        aaguid: None,
        user_verified,
        backup_eligible,
        backup_state,
        transports,
        platform,
        // The database's clock at insert time, at full precision. `stored.created_at` is whole
        // seconds: written as the enrolment time it would put a passkey enrolled in the same
        // second as the organization's enterprise start before it, and so count it as anchored.
        created_at: None,
        // The enrolling handler fills this in (`factor_anchor::enrolment_record`).
        enrolment: lullaby_common::factor::EnrolmentRecord::default(),
    })
}

/// Write back the outcome of a verified assertion: the credential (new counter
/// and backup state when `finish_authentication` updated it) and `last_used_at`.
pub(crate) async fn persist_authenticated_passkey(
    state: &AppState,
    stored: &StoredPasskey,
) -> Result<(), lullaby_common::Error> {
    let id = Uuid::parse_str(&stored.id)
        .map_err(|e| lullaby_common::Error::Internal(format!("Passkey id is not a UUID: {e}")))?;
    let passkey = serde_json::to_value(&stored.credential)?;
    let (_, backup_eligible, backup_state) = passkey_flags(&passkey);
    let found = state
        .storage
        .passkeys()
        .update_after_auth(id, &passkey, backup_eligible, backup_state, Utc::now())
        .await?;
    if !found {
        return Err(lullaby_common::Error::Internal(
            "Authenticated passkey no longer exists".to_string(),
        ));
    }
    // The owner is signing in with a passkey: a recovery hold on their factors ends.
    super::recovery_hold::on_passkey_used(state, id).await;
    Ok(())
}

// Temporary storage key prefix for WebAuthn registration state
const WEBAUTHN_REG_PREFIX: &str = "webauthn_reg:";
// Set (to "1") beside a registration whose start spent a `factor_enrol` proof; the finish
// relies on it once the account has a factor.
const WEBAUTHN_REG_PROVEN_PREFIX: &str = "webauthn_reg_proven:";

/// The step-up purpose a new factor needs when the account already has one.
pub(crate) const FACTOR_ENROL: &str = "factor_enrol";

/// `403 existing_factor_sign_in_required`: a factor cannot be added beside one on the strength of
/// an enrolment token, or of a start that spent no proof.
pub(crate) fn existing_factor_sign_in_required() -> ApiError {
    ApiError::from_code(
        ErrorCode::ExistingFactorSignInRequired,
        "This account already has a passkey or an authenticator app. Sign in with it to add another.",
    )
}

/// Enrolling a new second factor (a passkey, or an authenticator app) on an account that
/// already has one needs a `factor_enrol` step-up proof (`X-Lullaby-Step-Up`), minted with an
/// existing passkey or the app (`POST /account/step-up` refuses a code for this purpose).
/// Otherwise a session from a weaker sign-in (an email code on a passkey-only account) could
/// add its own factor and then pass every step-up. A first factor needs none.
///
/// Always on, and only a proof a passkey or the app made counts: it is spent with
/// [`super::step_up::spend_factor_change_proof`], which does not follow
/// `console_step_up_required` and refuses a proof with another method (or none).
///
/// An enrolment token (`claims` is `None`: a sign-in's forced enrolment, no session) can enrol
/// only a first factor; with one already there the person signs in with it instead
/// (`403 existing_factor_sign_in_required`).
///
/// `Ok(true)` when a proof was spent, `Ok(false)` for a first factor. The caller keeps the
/// answer with what it started (a pending secret, a registration) and checks it again at the
/// finish: a factor that appeared in between must not be added beside without a proof.
pub(crate) async fn require_enrol_proof(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    user: &lullaby_common::User,
    claims: Option<&lullaby_core::Claims>,
) -> Result<bool, ApiError> {
    if !(user.has_passkeys() || user.has_totp()) {
        return Ok(false);
    }
    match claims {
        Some(claims) => {
            super::step_up::spend_factor_change_proof(
                state,
                headers,
                user.id,
                Some(claims),
                FACTOR_ENROL,
            )
            .await?;
            Ok(true)
        }
        // Coded: the hosted page matches the code, not the text.
        None => Err(existing_factor_sign_in_required()),
    }
}

/// After a factor was enrolled in a session with a fresh proof, record that proof on that session:
/// add the factor's `amr` methods (`passkey` + `uv` for a user-verified passkey, `totp` for an
/// app whose code was just verified) to the session's stored `amr`, so the rest of the session
/// counts as signed in with a second factor (`console_guard::signed_in_with_second_factor`,
/// `mfa_policy::require_org_mfa`). Without it an administrator who adds a first factor is
/// refused `admin_mfa_sign_in_required` on the next console request and signed out, though the
/// person just proved the new factor and could sign in again with it.
///
/// Only the session that enrolled (`claims.sid`, of the account that enrolled), and only when the
/// request was authenticated by a real session: never for an enrolment-only or sign-in
/// enrolment token (`claims` is `None` or `scope` is set), never for an SSO-bound session
/// (`SSO_BINDING`; the storage call refuses a bound row too), never another session of the
/// account. The new factor needs no stronger proof than the sign-in it just made possible: with
/// no factor on the account, the person could sign in again with the new passkey (user-verified
/// is two factors alone) or the app plus the password; with a factor on the account, enrolling
/// another already needed a `factor_enrol` proof from the existing one.
///
/// A failure is logged, not raised: the factor is enrolled either way.
pub(crate) async fn record_enrolment_assurance(
    state: &AppState,
    user_id: Uuid,
    claims: Option<&lullaby_core::Claims>,
    from_enrolment_token: bool,
    methods: &[&str],
) {
    let Some(claims) = claims else { return };
    if from_enrolment_token
        || crate::sso_binding::current_is_bound()
        || claims.lullaby.as_ref().is_some_and(|l| l.sso_org.is_some())
    {
        return;
    }
    let Some(session_id) = claims.sid.as_deref().and_then(|s| Uuid::parse_str(s).ok()) else {
        return;
    };
    let methods: Vec<String> = methods.iter().map(|m| m.to_string()).collect();
    match state
        .storage
        .sessions()
        .add_session_amr(session_id, user_id, &methods)
        .await
    {
        Ok(Some(_)) => {
            tracing::info!(session_id = %session_id, ?methods, "Session assurance raised by a factor enrolled in it");
        }
        Ok(None) => {}
        Err(e) => {
            tracing::error!(session_id = %session_id, error = %e, "Could not record an enrolled factor on its session");
        }
    }
}

/// Start passkey registration. With a factor already on the account, needs a `factor_enrol`
/// proof ([`require_enrol_proof`]).
#[utoipa::path(
    post,
    path = "/2fa/passkey/register/start",
    tag = "Two-factor",
    operation_id = "passkey_register_start",
    responses(
        (status = 200, description = "Success", body = PasskeyStartResponse),
        (status = 404, description = "Not found", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn passkey_register_start(
    State(state): State<AppState>,
    Extension(user_uuid): Extension<Uuid>,
    headers: axum::http::HeaderMap,
    claims: Option<Extension<lullaby_core::Claims>>,
    // An enrolment-only token only reads here; the finish spends it.
    _scope: Option<Extension<super::sso_enrol::EnrolmentScope>>,
) -> Result<Json<PasskeyStartResponse>, ApiError> {
    let user_id = user_uuid.to_string();

    // Get user
    let user = state
        .storage
        .users()
        .get(user_uuid)
        .await?
        .ok_or(ApiError::from_code(
            ErrorCode::UserNotFound,
            "User not found",
        ))?;
    let proof_spent = require_enrol_proof(
        &state,
        &headers,
        &user,
        claims.as_ref().map(|Extension(c)| c),
    )
    .await?;

    let existing = load_stored_passkeys(&state, user_uuid).await?;

    // Get display name
    let display_name = user.name.as_deref().unwrap_or(&user.email);

    // Start registration
    let (challenge, reg_state) = state
        .webauthn
        .start_registration(&user_id, &user.email, display_name, &existing)
        .map_err(ApiError::internal_from)?;

    // Store registration state temporarily
    let session_id = Uuid::new_v4().to_string();
    let state_json = serde_json::to_string(&reg_state)?;

    // Store in sessions (reusing session store for temporary state)
    let session_key = format!("{}{}", WEBAUTHN_REG_PREFIX, session_id);
    state
        .storage
        .sessions()
        .store_temp(&session_key, &state_json, 300)
        .await?;
    if proof_spent {
        state
            .storage
            .sessions()
            .store_temp(
                &format!("{WEBAUTHN_REG_PROVEN_PREFIX}{session_id}"),
                "1",
                300,
            )
            .await?;
    }

    // Convert challenge to JSON value
    let challenge_json = serde_json::to_value(&challenge)?;

    Ok(Json(PasskeyStartResponse {
        challenge: challenge_json,
        session_id,
    }))
}

/// Complete passkey registration
#[utoipa::path(
    post,
    path = "/2fa/passkey/register/finish",
    tag = "Two-factor",
    operation_id = "passkey_register_finish",
    request_body = PasskeyFinishRequest,
    responses(
        (status = 200, description = "Success", body = PasskeyInfo),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 403, description = "A factor appeared after a start that spent no proof (`existing_factor_sign_in_required`), or a user mismatch", body = crate::openapi::ErrorBody),
        (status = 409, description = "Conflict", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn passkey_register_finish(
    State(state): State<AppState>,
    Extension(user_uuid): Extension<Uuid>,
    claims: Option<Extension<lullaby_core::Claims>>,
    scope: Option<Extension<super::sso_enrol::EnrolmentScope>>,
    Json(req): Json<PasskeyFinishRequest>,
) -> Result<Json<PasskeyInfo>, ApiError> {
    let user_id = user_uuid.to_string();

    // Get registration state
    let session_key = format!("{}{}", WEBAUTHN_REG_PREFIX, req.session_id);
    let state_json = state
        .storage
        .sessions()
        .get_temp(&session_key)
        .await?
        .ok_or(ApiError::from_code(
            ErrorCode::InvalidOrExpiredSession,
            "Invalid or expired session",
        ))?;

    let reg_state: RegistrationState =
        serde_json::from_str(&state_json).map_err(ApiError::internal_from)?;

    // Verify user matches
    if reg_state.user_id != user_id {
        return Err(ApiError::from_code(
            ErrorCode::UserMismatch,
            "User mismatch",
        ));
    }

    // Check expiry
    if reg_state.expires_at < Utc::now().timestamp() {
        return Err(ApiError::from_code(
            ErrorCode::SessionExpired,
            "Session expired",
        ));
    }

    // Parse the credential from JSON
    let credential: webauthn_rs::prelude::RegisterPublicKeyCredential =
        serde_json::from_value(req.credential).map_err(|e| {
            tracing::warn!(user_id = %user_uuid, error = %e, "Passkey credential did not parse");
            ApiError::from_code(ErrorCode::InvalidCredential, "Invalid credential")
        })?;

    // Complete registration
    let stored_passkey = state
        .webauthn
        .finish_registration(&reg_state, &credential, &req.name)
        .map_err(|e| {
            tracing::warn!(user_id = %user_uuid, error = %e, "Passkey registration failed");
            ApiError::from_code(ErrorCode::RegistrationFailed, "Registration failed")
        })?;

    let mut new_passkey =
        new_passkey_from_stored(&stored_passkey, None).map_err(ApiError::internal_from)?;
    // How it was enrolled: the enrolling session's `amr`, binding and
    // factor, recorded with the row so a passkey never exists without them.
    new_passkey.enrolment = match &scope {
        Some(Extension(scope)) => super::sso_enrol::record(scope),
        None => {
            super::factor_anchor::enrolment_record(&state, claims.as_ref().map(|Extension(c)| c))
                .await
        }
    };
    // An enrolment-only token is spent after the credential checked out and before the row is
    // written: of two concurrent finishes one wins.
    if let Some(Extension(scope)) = &scope {
        if !super::sso_enrol::spend(&state, scope).await? {
            return Err(super::sso_enrol::spent());
        }
    }
    // Decided with the account row locked: a start that spent no proof (the account had no
    // factor) must not add a passkey beside one that has appeared since (the app switched on).
    let proof_spent = state
        .storage
        .sessions()
        .get_temp(&format!("{WEBAUTHN_REG_PROVEN_PREFIX}{}", req.session_id))
        .await?
        .is_some();
    match state
        .storage
        .passkeys()
        .insert_checked(user_uuid, &new_passkey, proof_spent)
        .await?
    {
        lullaby_storage::PasskeyInsert::Added => {}
        lullaby_storage::PasskeyInsert::Duplicate => {
            return Err(ApiError::from_code(
                ErrorCode::PasskeyAlreadyRegistered,
                "This passkey is already registered",
            ));
        }
        lullaby_storage::PasskeyInsert::FactorAppeared => {
            return Err(existing_factor_sign_in_required());
        }
    }

    // Clean up registration state
    let _ = state.storage.sessions().delete_temp(&session_key).await;
    let _ = state
        .storage
        .sessions()
        .delete_temp(&format!("{WEBAUTHN_REG_PROVEN_PREFIX}{}", req.session_id))
        .await;
    audit_passkey(&state, user_uuid, lullaby_common::AuditAction::PasskeyAdded).await;
    // A user-verified credential is two factors on its own (`amr::passkey_methods`): this
    // session proved it just now.
    if new_passkey.user_verified {
        record_enrolment_assurance(
            &state,
            user_uuid,
            claims.as_ref().map(|Extension(c)| c),
            scope.is_some(),
            &["passkey", "uv"],
        )
        .await;
    }

    Ok(Json(PasskeyInfo {
        id: stored_passkey.id,
        name: stored_passkey.name,
        created_at: stored_passkey.created_at,
        last_used_at: stored_passkey.last_used_at,
        platform: new_passkey.platform,
        aaguid: new_passkey
            .aaguid
            .as_deref()
            .filter(|bytes| !bytes.is_empty())
            .map(hex_lower),
    }))
}

/// Audit row for a passkey added or removed. Writing it also fires the `User.Passkey.Added` /
/// `User.Passkey.Removed` hook. A failed write is logged; the change itself already happened.
pub(crate) async fn audit_passkey(
    state: &AppState,
    user_id: Uuid,
    action: lullaby_common::AuditAction,
) {
    let audit = lullaby_common::AuditLog::new(user_id, action);
    if let Err(e) = state.storage.audit().record_audit(&audit).await {
        tracing::error!(user_id = %user_id, error = %e, "Passkey audit write failed");
    }
}

/// List user's passkeys
#[utoipa::path(
    get,
    path = "/2fa/passkeys",
    tag = "Two-factor",
    operation_id = "passkey_list",
    responses(
        (status = 200, description = "Success", body = PasskeyListResponse),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn passkey_list(
    State(state): State<AppState>,
    Extension(user_uuid): Extension<Uuid>,
) -> Result<Json<PasskeyListResponse>, ApiError> {
    let rows = state.storage.passkeys().list_for_user(user_uuid).await?;

    let passkeys: Vec<PasskeyInfo> = rows.iter().map(PasskeyInfo::from).collect();

    Ok(Json(PasskeyListResponse { passkeys }))
}

/// Delete a passkey
///
/// Needs a `passkey_change` step-up proof (`POST /account/step-up`, sent in `X-Lullaby-Step-Up`):
/// a stolen access token alone cannot remove the account's passkeys. Without one: `403
/// step_up_required` with `purpose: passkey_change`.
#[utoipa::path(
    delete,
    path = "/2fa/passkeys/{id}",
    tag = "Two-factor",
    operation_id = "passkey_delete",
    params(("id" = String, Path)),
    responses(
        (status = 204, description = "Success"),
        (status = 403, description = "No `passkey_change` step-up proof in `X-Lullaby-Step-Up` (`error: step_up_required`, `purpose: passkey_change`)", body = crate::openapi::ErrorBody),
        (status = 404, description = "Not found", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn passkey_delete(
    State(state): State<AppState>,
    Extension(user_uuid): Extension<Uuid>,
    claims: Option<Extension<lullaby_core::Claims>>,
    headers: axum::http::HeaderMap,
    Path(passkey_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    // An id that is not a UUID cannot name a passkey.
    let not_found = || ApiError::from_code(ErrorCode::PasskeyNotFound, "Passkey not found");
    let passkey_id = Uuid::parse_str(&passkey_id).map_err(|_| not_found())?;

    // One of the caller's own passkeys, before a proof is spent on it.
    let owned = state.storage.passkeys().list_for_user(user_uuid).await?;
    if !owned.iter().any(|row| row.id == passkey_id) {
        return Err(not_found());
    }
    // A bearer token alone never removes a passkey: a `passkey_change` step-up proof, minted
    // with a passkey assertion or the authenticator app (never a code to the phone or inbox).
    super::step_up::spend_factor_change_proof(
        &state,
        &headers,
        user_uuid,
        claims.as_ref().map(|Extension(c)| c),
        "passkey_change",
    )
    .await?;
    remove_passkey(&state, user_uuid, passkey_id).await
}

/// Delete `passkey_id` of `user_id` and audit it. The caller has proved the right to.
async fn remove_passkey(
    state: &AppState,
    user_id: Uuid,
    passkey_id: Uuid,
) -> Result<StatusCode, ApiError> {
    if !state.storage.passkeys().delete(user_id, passkey_id).await? {
        return Err(ApiError::from_code(
            ErrorCode::PasskeyNotFound,
            "Passkey not found",
        ));
    }
    audit_passkey(state, user_id, lullaby_common::AuditAction::PasskeyRemoved).await;

    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use webauthn_rs::prelude::Passkey;

    // Serialized by webauthn-rs 0.5 (`serde_json::to_string(&Passkey)`): the
    // credential id is the base64url string at `cred.cred_id`. The same strings
    // seed the backfill test in `crates/storage/tests/passkeys.rs`.
    const PASSKEY_A: &str = r#"{"cred":{"cred_id":"AQIDBAUGBwgJCgsMDQ4PEA","cred":{"type_":"ES256","key":{"EC_EC2":{"curve":"SECP256R1","x":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA","y":"ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8"}}},"counter":0,"transports":null,"user_verified":true,"backup_eligible":false,"backup_state":false,"registration_policy":"preferred","extensions":{"cred_protect":"Ignored","hmac_create_secret":"NotRequested","appid":"NotRequested","cred_props":"Ignored"},"attestation":{"data":"None","metadata":"None"},"attestation_format":"none"}}"#;
    const PASSKEY_B: &str = r#"{"cred":{"cred_id":"----__79EBESExQVFhcYGfo","cred":{"type_":"ES256","key":{"EC_EC2":{"curve":"SECP256R1","x":"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2A","y":"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1-f4A"}}},"counter":7,"transports":["internal","hybrid"],"user_verified":true,"backup_eligible":true,"backup_state":true,"registration_policy":"required","extensions":{"cred_protect":"Ignored","hmac_create_secret":"NotRequested","appid":"NotRequested","cred_props":"Ignored"},"attestation":{"data":"None","metadata":"None"},"attestation_format":"none"}}"#;

    /// The forced-enrolment refusal on an account that already has a factor carries its code,
    /// which the hosted page matches (`isExistingFactorRefusal`), with the text as `message`.
    #[tokio::test]
    async fn the_existing_factor_refusal_is_coded() {
        use axum::response::IntoResponse;
        let state = crate::test_support::test_state().await;
        let mut user = lullaby_common::User::new("factor@example.invalid".into(), String::new());
        user.totp_enabled = true;
        user.totp_secret = Some("enc:test".into());
        let err = require_enrol_proof(&state, &axum::http::HeaderMap::new(), &user, None)
            .await
            .expect_err("refused without a session");
        let res = err.into_response();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(
            body,
            serde_json::json!({
                "error": "existing_factor_sign_in_required",
                "message": "This account already has a passkey or an authenticator app. Sign in with it to add another.",
            })
        );
    }

    fn stored(json: &str, id: Uuid, name: &str) -> StoredPasskey {
        StoredPasskey {
            id: id.to_string(),
            name: name.to_string(),
            credential: serde_json::from_str::<Passkey>(json).expect("fixture parses"),
            created_at: 1_760_000_000,
            last_used_at: None,
        }
    }

    /// Needs `LULLABY_TEST_DATABASE_URL`; skipped without it. Registers a soft passkey through the
    /// real handlers, removes it, and checks each step left its audit row.
    #[tokio::test]
    async fn adding_and_removing_a_passkey_is_audited() {
        use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};
        if crate::test_support::test_database_url().is_none() {
            return;
        }
        let state = crate::test_support::test_state().await;
        let user = lullaby_common::User::new(
            format!("passkey-audit-{}@example.invalid", Uuid::new_v4()),
            String::new(),
        );
        state.storage.users().create(&user).await.unwrap();

        let Json(start) = passkey_register_start(
            State(state.clone()),
            Extension(user.id),
            axum::http::HeaderMap::new(),
            None,
            None,
        )
        .await
        .unwrap();
        let ccr = serde_json::from_value(start.challenge).unwrap();
        let mut authenticator = WebauthnAuthenticator::new(SoftPasskey::new(true));
        // test_state's WebAuthn service is for rp id `localhost` at this origin.
        let credential = authenticator
            .do_registration(
                webauthn_rs::prelude::Url::parse("http://localhost:3005").unwrap(),
                ccr,
            )
            .unwrap();
        let Json(added) = passkey_register_finish(
            State(state.clone()),
            Extension(user.id),
            None,
            None,
            Json(PasskeyFinishRequest {
                session_id: start.session_id,
                name: "Soft key".to_string(),
                credential: serde_json::to_value(&credential).unwrap(),
            }),
        )
        .await
        .unwrap();
        // The route's step-up rule is covered by `factor_change_tests`; this is the removal.
        let status = remove_passkey(&state, user.id, Uuid::parse_str(&added.id).unwrap())
            .await
            .unwrap();
        assert_eq!(status, StatusCode::NO_CONTENT);

        let actions: Vec<lullaby_common::AuditAction> = state
            .storage
            .audit()
            .get_user_audit_logs(user.id, 20)
            .await
            .unwrap()
            .into_iter()
            .map(|log| log.action)
            .collect();
        assert!(
            actions.contains(&lullaby_common::AuditAction::PasskeyAdded),
            "{actions:?}"
        );
        assert!(
            actions.contains(&lullaby_common::AuditAction::PasskeyRemoved),
            "{actions:?}"
        );

        state.storage.users().delete(user.id).await.unwrap();
    }

    #[test]
    fn credential_id_is_the_base64url_cred_id_field() {
        for json in [PASSKEY_A, PASSKEY_B] {
            let passkey: Passkey = serde_json::from_str(json).expect("fixture parses");
            let value = serde_json::to_value(&passkey).expect("serializes");
            let encoded = value["cred"]["cred_id"].as_str().expect("cred_id string");
            let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(encoded)
                .expect("base64url");
            assert_eq!(decoded, passkey.cred_id().to_vec());
        }
    }

    #[test]
    fn new_passkey_lifts_columns_out_of_the_credential() {
        let id = Uuid::new_v4();
        let row = new_passkey_from_stored(&stored(PASSKEY_B, id, "Phone"), Some("ios".into()))
            .expect("converts");
        assert_eq!(row.id, id);
        assert_eq!(row.name, "Phone");
        assert_eq!(row.credential_id.len(), 17);
        assert_eq!(
            &row.credential_id[..6],
            &[0xfb, 0xef, 0xbe, 0xff, 0xfe, 0xfd]
        );
        assert!(row.user_verified && row.backup_eligible && row.backup_state);
        assert_eq!(
            row.transports,
            Some(serde_json::json!(["internal", "hybrid"]))
        );
        assert_eq!(row.platform.as_deref(), Some("ios"));
        assert_eq!(row.created_at, None, "the database stamps the enrolment");

        let plain = new_passkey_from_stored(&stored(PASSKEY_A, Uuid::new_v4(), "Key"), None)
            .expect("converts");
        assert!(plain.user_verified && !plain.backup_eligible && !plain.backup_state);
        assert_eq!(plain.transports, None);
    }

    #[test]
    fn row_round_trips_to_the_stored_passkey() {
        let id = Uuid::new_v4();
        let original = stored(PASSKEY_B, id, "Phone");
        let new = new_passkey_from_stored(&original, None).expect("converts");
        let row = StoredPasskeyRow {
            id: new.id,
            user_id: Uuid::new_v4(),
            credential_id: new.credential_id,
            name: new.name,
            passkey: new.passkey,
            aaguid: None,
            user_verified: new.user_verified,
            backup_eligible: new.backup_eligible,
            backup_state: new.backup_state,
            transports: new.transports,
            platform: None,
            created_at: chrono::DateTime::from_timestamp(1_760_000_000, 0).unwrap(),
            last_used_at: None,
            enrolled_sso_org_id: None,
        };
        let back = stored_from_row(&row).expect("parses");
        assert_eq!(back.id, id.to_string());
        assert_eq!(back.name, "Phone");
        assert_eq!(back.created_at, 1_760_000_000);
        assert_eq!(back.last_used_at, None);
        assert_eq!(back.credential.cred_id(), original.credential.cred_id());
    }

    fn bare_row() -> StoredPasskeyRow {
        StoredPasskeyRow {
            id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            credential_id: vec![1],
            name: "Phone".into(),
            passkey: serde_json::json!({}),
            aaguid: None,
            user_verified: true,
            backup_eligible: false,
            backup_state: false,
            transports: None,
            platform: None,
            created_at: Utc::now(),
            last_used_at: None,
            enrolled_sso_org_id: None,
        }
    }

    #[test]
    fn list_item_carries_platform_and_aaguid_hex_when_present() {
        let mut row = bare_row();
        row.platform = Some("ios".into());
        row.aaguid = Some(vec![0x00, 0xab, 0x10, 0xff]);
        let value = serde_json::to_value(PasskeyInfo::from(&row)).expect("serializes");
        assert_eq!(value["platform"], "ios");
        assert_eq!(value["aaguid"], "00ab10ff");
        assert_eq!(value["name"], "Phone");

        let value = serde_json::to_value(PasskeyInfo::from(&bare_row())).expect("serializes");
        assert!(value["platform"].is_null(), "platform is nullable");
        assert!(
            value.get("aaguid").is_none(),
            "aaguid is omitted when unknown"
        );
    }

    #[test]
    fn unparseable_row_is_skipped() {
        let row = StoredPasskeyRow {
            id: Uuid::new_v4(),
            user_id: Uuid::new_v4(),
            credential_id: vec![1],
            name: "Broken".into(),
            passkey: serde_json::json!({"cred": "nope"}),
            aaguid: None,
            user_verified: false,
            backup_eligible: false,
            backup_state: false,
            transports: None,
            platform: None,
            created_at: Utc::now(),
            last_used_at: None,
            enrolled_sso_org_id: None,
        };
        assert!(stored_from_row(&row).is_none());
    }
}
