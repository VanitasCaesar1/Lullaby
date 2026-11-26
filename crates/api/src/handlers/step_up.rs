//! Step-up proofs for every app (plan W1.7).
//!
//! A sensitive action (break-the-glass, removing a factor, deleting the account) needs more than
//! a bearer token: the person proves presence again, by a one-time code to the account's
//! verified phone or email, or by a passkey, and gets a short-lived proof bound to the user, the
//! session and one purpose. The proof is spent once, either by this service itself or by a
//! machine client through `POST /internal/step-up/consume`.
//!
//! Routes (signed-in):
//! - `POST /account/step-up/otp`: send a code; `{request_id, channel, destination_hint}`.
//! - `POST /account/step-up/passkey/start`: `{challenge_id, challenge}` for
//!   `navigator.credentials.get`.
//! - `POST /account/step-up`: `{purpose, method: "otp", request_id, otp}`,
//!   `{purpose, method: "totp", code}` or
//!   `{purpose, method: "passkey", challenge_id, credential}`; answers
//!   `{proof_token, purpose, expires_in}`.
//!
//! The `console_*` purposes are spent by Lullaby's own admin routes
//! (`handlers::console_guard`); an administrator always has a TOTP app or a passkey, so the
//! console asks for one of those.
//!
//! A password is not accepted here: a step-up guards against a stolen session, and a password
//! is the factor most often stolen with it.

use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::{Duration, Utc};
use lullaby_common::step_up::{ANCHORED_STEP_UP_PURPOSES, FACTOR_ONLY_STEP_UP_PURPOSES};
use lullaby_core::{AuthenticationState, Claims, JwtService};
use lullaby_storage::NewStepUpProof;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::coded_error::opaque;
use super::factor_anchor::{is_anchored_for_org, FactorId};
use super::reauth::{self, ReauthOtpResponse};
use crate::{error::ApiError, AppState};

/// Lifetime of a proof.
pub const PROOF_TTL_SECS: i64 = 300;
/// Lifetime of a passkey challenge.
const PASSKEY_CHALLENGE_TTL: u64 = 300;
const PASSKEY_STATE_PREFIX: &str = "step_up_webauthn:";
const PASSKEY_CLAIM_PREFIX: &str = "step_up_webauthn_claim:";

fn invalid_purpose() -> ApiError {
    ApiError::bad_request("invalid_purpose", "Unknown step-up purpose.")
}

fn failed() -> ApiError {
    ApiError::unauthorized("step_up_failed", reauth::REAUTH_FAILED)
}

fn session_required() -> ApiError {
    ApiError::unauthorized("session_required", "Sign in again to continue.")
}

async fn active_user(state: &AppState, user_id: Uuid) -> Result<lullaby_common::User, ApiError> {
    let user = state
        .storage
        .users()
        .get(user_id)
        .await?
        .ok_or_else(|| ApiError::not_found("user_not_found", "User not found"))?;
    super::ensure_user_active(user)
}

/// The session the bearer token belongs to; a proof is bound to it.
fn session_of(claims: &Claims) -> Result<Uuid, ApiError> {
    claims
        .sid
        .as_deref()
        .and_then(|sid| Uuid::parse_str(sid).ok())
        .ok_or_else(session_required)
}

/// POST /account/step-up/otp — send a step-up code to the verified phone, else email.
#[utoipa::path(
    post,
    path = "/account/step-up/otp",
    tag = "Step-up",
    operation_id = "send_step_up_code",
    responses(
        (status = 200, description = "Success", body = ReauthOtpResponse),
        (status = 401, response = crate::openapi::EmptyRefusal)
    ),
    security(("bearer" = []))
)]
pub async fn send_step_up_code(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<ReauthOtpResponse>, ApiError> {
    let user = active_user(&state, user_id).await?;
    reauth::send_code(&state, &user).await.map(Json)
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
#[schema(as = StepUpPasskeyStartResponse)]
pub struct PasskeyStartResponse {
    pub challenge_id: String,
    pub challenge: serde_json::Value,
}

/// POST /account/step-up/passkey/start — a WebAuthn assertion challenge for the caller's
/// passkeys.
///
/// A session bound to an organization's IdP (design §A.5) is offered only the passkeys that are
/// anchored for that organization: a passkey its IdP could have enrolled proves nothing.
#[utoipa::path(
    post,
    path = "/account/step-up/passkey/start",
    tag = "Step-up",
    operation_id = "start_step_up_passkey",
    responses(
        (status = 200, description = "Success", body = PasskeyStartResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain),
        (status = 401, response = crate::openapi::EmptyRefusal)
    ),
    security(("bearer" = []))
)]
pub async fn start_step_up_passkey(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<PasskeyStartResponse>, ApiError> {
    let user = active_user(&state, user_id).await?;
    let mut credentials = super::passkey::load_stored_passkeys(&state, user.id).await?;
    if let Some(org_id) = crate::sso_binding::current_or_none().sso_org_id {
        let factors = super::factor_anchor::load_user_factors(&state, user.id).await?;
        let ctx = super::factor_anchor::anchor_context(&state, org_id).await?;
        credentials.retain(|c| {
            Uuid::parse_str(&c.id).is_ok_and(|id| {
                super::factor_anchor::is_anchored(&factors, FactorId::Passkey(id), &ctx)
            })
        });
    }
    if credentials.is_empty() {
        return Err(ApiError::bad_request(
            "no_passkeys",
            "This account has no passkey. Use a code instead.",
        ));
    }
    let (challenge, auth_state) = state
        .webauthn
        .start_authentication(&user.id.to_string(), &credentials)
        .map_err(|e| {
            tracing::error!(error = %e, "step-up passkey challenge failed");
            ApiError::internal()
        })?;
    let challenge_id = opaque("spk_");
    state
        .storage
        .sessions()
        .store_temp(
            &format!("{PASSKEY_STATE_PREFIX}{challenge_id}"),
            &serde_json::to_string(&auth_state)?,
            PASSKEY_CHALLENGE_TTL,
        )
        .await
        .map_err(ApiError::internal_from)?;
    Ok(Json(PasskeyStartResponse {
        challenge_id,
        challenge: serde_json::to_value(&challenge)?,
    }))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum StepUpMethod {
    Otp,
    Passkey,
    /// The current code of the account's authenticator app.
    Totp,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct StepUpRequest {
    pub purpose: String,
    pub method: StepUpMethod,
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default)]
    pub otp: Option<String>,
    #[serde(default)]
    pub challenge_id: Option<String>,
    #[serde(default)]
    pub credential: Option<serde_json::Value>,
    /// The authenticator-app code (`method: "totp"`).
    #[serde(default)]
    pub code: Option<String>,
    /// The organization whose IdP could have influenced the factor, for the anchored purposes
    /// (`sso_session_widen`, `sso_link_allow`, `sso_link_remove`, `sso_config_approve`): the factor must be anchored
    /// for it (design §A.9). A bound session names its own organization, or none.
    #[serde(default)]
    pub organization_id: Option<Uuid>,
}

#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct StepUpResponse {
    pub proof_token: String,
    pub purpose: String,
    pub expires_in: i64,
}

/// Check a passkey assertion against a challenge issued to `user`, once. Returns the passkey's
/// row id when it can be read (the anchored purposes need to know which passkey proved).
async fn verify_passkey(
    state: &AppState,
    user: &lullaby_common::User,
    challenge_id: Option<&str>,
    credential: Option<serde_json::Value>,
) -> Result<Option<Uuid>, ApiError> {
    let challenge_id = challenge_id
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .ok_or_else(|| ApiError::bad_request("reauth_required", reauth::REAUTH_REQUIRED))?;
    let credential = credential
        .ok_or_else(|| ApiError::bad_request("reauth_required", reauth::REAUTH_REQUIRED))?;
    let key = format!("{PASSKEY_STATE_PREFIX}{challenge_id}");
    let auth_state: AuthenticationState = match state
        .storage
        .sessions()
        .get_temp(&key)
        .await
        .map_err(ApiError::internal_from)?
    {
        Some(json) => serde_json::from_str(&json).map_err(ApiError::internal_from)?,
        None => return Err(failed()),
    };
    if auth_state.user_id != user.id.to_string() {
        tracing::warn!(user_id = %user.id, "step-up passkey challenge of another user");
        return Err(failed());
    }
    // One answer per challenge, even for two concurrent requests.
    let claimed = state
        .cache
        .incr_with_ttl(
            &format!("{PASSKEY_CLAIM_PREFIX}{challenge_id}"),
            PASSKEY_CHALLENGE_TTL,
        )
        .await
        .map_err(ApiError::internal_from)?;
    if claimed != Some(1) {
        return Err(failed());
    }
    let _ = state.storage.sessions().delete_temp(&key).await;

    let credential: webauthn_rs::prelude::PublicKeyCredential =
        serde_json::from_value(credential).map_err(|_| failed())?;
    let mut credentials = super::passkey::load_stored_passkeys(state, user.id).await?;
    let outcome = state
        .webauthn
        .finish_authentication(&auth_state, &credential, &credentials)
        .map_err(|e| {
            tracing::warn!(user_id = %user.id, error = %e, "step-up passkey rejected");
            failed()
        })?;
    if let Some(stored) = credentials.iter_mut().find(|s| s.id == outcome.passkey_id) {
        if let Some(updated) = outcome.updated_credential {
            stored.credential = updated;
        }
        stored.last_used_at = Some(Utc::now().timestamp());
        super::passkey::persist_authenticated_passkey(state, stored).await?;
    }
    Ok(Uuid::parse_str(&outcome.passkey_id).ok())
}

/// Check the current code of `user`'s authenticator app, once: the same code does not mint a
/// second proof within its window.
async fn verify_totp(
    state: &AppState,
    user: &lullaby_common::User,
    code: Option<&str>,
) -> Result<(), ApiError> {
    let code = code
        .map(str::trim)
        .filter(|c| !c.is_empty() && c.len() <= 12)
        .ok_or_else(|| ApiError::bad_request("reauth_required", reauth::REAUTH_REQUIRED))?;
    let secret = user
        .totp_secret
        .as_deref()
        .filter(|_| user.totp_enabled)
        .ok_or_else(|| {
            ApiError::bad_request(
                "no_totp",
                "This account has no authenticator app. Use a code or a passkey instead.",
            )
        })?;
    reauth::count_proof_attempt(state, user.id).await?;
    // Accepted once: a code already used here or at sign-in is refused.
    let valid = super::totp::accept_totp_code(state, user, secret, code)
        .await
        .map_err(ApiError::internal_from)?;
    if !valid {
        tracing::warn!(user_id = %user.id, "step-up authenticator code rejected");
        return Err(failed());
    }
    Ok(())
}

/// POST /account/step-up — prove presence and get a proof for one purpose.
///
/// # Errors
/// - `400` unknown purpose, or no code or passkey answer
/// - `401` wrong code or passkey, or a token without a session
/// - `400 factor_proof_required` a code to the phone or inbox for `factor_enrol`, `mfa_change`
///   or `passkey_change` (a passkey or the authenticator app only), or for an anchored purpose
/// - `403` no verified phone or email (code method)
/// - `429` too many attempts
#[utoipa::path(
    post,
    path = "/account/step-up",
    tag = "Step-up",
    operation_id = "complete_step_up",
    request_body = StepUpRequest,
    responses(
        (status = 201, description = "Success", body = StepUpResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 403, description = "Forbidden", body = crate::openapi::ApiErrorPlain),
        (status = 401, response = crate::openapi::EmptyRefusal)
    ),
    security(("bearer" = []))
)]
pub async fn complete_step_up(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    Json(request): Json<StepUpRequest>,
) -> Result<(StatusCode, Json<StepUpResponse>), ApiError> {
    if !state.config.step_up.allows(&request.purpose) {
        return Err(invalid_purpose());
    }
    let session_id = session_of(&claims)?;
    // A session bound to an organization's IdP steps up only for what the IdP can vouch for in
    // that organization (§A.5 part 4): the org-scoped purposes and widening, never a person-
    // scoped one, and never by a code (the code route is refused for it).
    let binding = crate::sso_binding::current_or_none();
    if binding.is_bound()
        && (!bound_session_may_step_up(&request.purpose)
            || matches!(request.method, StepUpMethod::Otp))
    {
        return Err(crate::sso_binding::org_bound());
    }
    let user = active_user(&state, user_id).await?;
    // The anchored purposes (§A.11), and every step-up of a bound session: a passkey or the
    // authenticator app only, that is anchored for the organization named (or, for a bound
    // session, its own).
    let anchor_org =
        if binding.is_bound() || ANCHORED_STEP_UP_PURPOSES.contains(&request.purpose.as_str()) {
            Some(anchor_org(&state, request.organization_id).await?)
        } else {
            None
        };
    let mut proving_factor = None;
    let method = match request.method {
        // A change to the factors themselves is vouched for by a factor, never by a code to a
        // phone or inbox (`FACTOR_ONLY_STEP_UP_PURPOSES`).
        StepUpMethod::Otp if FACTOR_ONLY_STEP_UP_PURPOSES.contains(&request.purpose.as_str()) => {
            return Err(ApiError::coded(
                StatusCode::BAD_REQUEST,
                "factor_proof_required",
                "Use your passkey or authenticator app to change your sign-in methods.",
            ));
        }
        StepUpMethod::Otp if anchor_org.is_some() => {
            return Err(ApiError::coded(
                StatusCode::BAD_REQUEST,
                "factor_proof_required",
                "Use your passkey or authenticator app.",
            ));
        }
        StepUpMethod::Otp => {
            reauth::verify_code(&state, &user, &request.request_id, &request.otp).await?;
            "otp"
        }
        StepUpMethod::Passkey => {
            let passkey = verify_passkey(
                &state,
                &user,
                request.challenge_id.as_deref(),
                request.credential,
            )
            .await?;
            proving_factor = passkey.map(FactorId::Passkey);
            "passkey"
        }
        StepUpMethod::Totp => {
            verify_totp(&state, &user, request.code.as_deref()).await?;
            proving_factor = Some(FactorId::Totp);
            "totp"
        }
    };
    if let Some(org_id) = anchor_org {
        let anchored = match proving_factor {
            Some(factor) => is_anchored_for_org(&state, user.id, org_id, factor).await?,
            None => false,
        };
        if !anchored {
            tracing::warn!(user_id = %user.id, purpose = %request.purpose, method, "step-up factor not anchored");
            return Err(ApiError::forbidden(
                "factor_not_anchored",
                "This passkey or authenticator app cannot approve this. Use one you set up \
                 before your organization turned on single sign-on.",
            ));
        }
    }

    let proof = opaque("spt_");
    state
        .storage
        .step_up_proofs()
        .insert_step_up_proof_with(&NewStepUpProof {
            token_hash: &JwtService::hash_refresh_token(&proof),
            user_id: user.id,
            session_id,
            purpose: &request.purpose,
            expires_at: Utc::now() + Duration::seconds(PROOF_TTL_SECS),
            method: Some(method),
            // The organization a bound session's proof is for: a caller refuses a proof whose
            // organization is not the one of the action.
            sso_org_id: binding.sso_org_id,
            // Which organization the factor was anchored for, so the removal of one organization's
            // link cannot spend a proof anchored for another (migration 070).
            anchor_org_id: anchor_org,
        })
        .await
        .map_err(ApiError::internal_from)?;
    tracing::info!(user_id = %user.id, purpose = %request.purpose, method, "step-up proof issued");
    Ok((
        StatusCode::CREATED,
        Json(StepUpResponse {
            proof_token: proof,
            purpose: request.purpose,
            expires_in: PROOF_TTL_SECS,
        }),
    ))
}

/// What a session bound to an organization's IdP may step up for: the org-scoped purposes
/// (`emergency_access`, `billing_cancel`, `billing_refund`) and widening itself.
fn bound_session_may_step_up(purpose: &str) -> bool {
    purpose == "sso_session_widen" || super::sso_reauth::IDP_REAUTH_PURPOSES.contains(&purpose)
}

/// The organization an anchored purpose measures its factor against: a bound session's own (a
/// request that names another is `403 sso_session_org_bound`), else the one the request names,
/// which must exist.
async fn anchor_org(state: &AppState, requested: Option<Uuid>) -> Result<Uuid, ApiError> {
    if let Some(bound) = crate::sso_binding::current_or_none().sso_org_id {
        return match requested {
            Some(org_id) if org_id != bound => Err(crate::sso_binding::org_bound()),
            _ => Ok(bound),
        };
    }
    let org_id = requested.ok_or_else(|| {
        ApiError::bad_request(
            "organization_required",
            "Name the organization this is for.",
        )
    })?;
    state
        .storage
        .organizations()
        .get_organization(org_id)
        .await?
        .map(|org| org.id)
        .ok_or_else(|| ApiError::bad_request("organization_not_found", "Organization not found"))
}

/// The proof of the request in `headers` (`X-Lullaby-Step-Up`), spent for `purpose` on the
/// caller's transaction (`conn`), bound to `user_id` and `session_id`. Unlike the console's
/// `spend_proof` it never switches itself off (design §A.11). A proof of an anchored or
/// factor-only purpose (`FACTOR_ONLY_STEP_UP_PURPOSES`) counts only when it records a passkey or
/// authenticator app (`complete_step_up` mints no other, and a proof written some other way is
/// refused). `403 step_up_required` otherwise.
pub async fn spend_account_proof_in(
    state: &AppState,
    conn: &mut lullaby_storage::PgConnection,
    headers: &axum::http::HeaderMap,
    user_id: Uuid,
    session_id: Uuid,
    purpose: &str,
) -> Result<lullaby_storage::SpentStepUpProof, ApiError> {
    let required =
        || ApiError::forbidden("step_up_required", super::console_guard::STEP_UP_REQUIRED);
    let proof = headers
        .get(super::console_guard::STEP_UP_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|p| !p.is_empty() && p.len() <= 256)
        .ok_or_else(required)?;
    let spent = state
        .storage
        .step_up_proofs()
        .consume_step_up_proof_in(
            conn,
            &JwtService::hash_refresh_token(proof),
            user_id,
            session_id,
            purpose,
        )
        .await
        .map_err(ApiError::internal_from)?
        .ok_or_else(required)?;
    if (ANCHORED_STEP_UP_PURPOSES.contains(&purpose)
        || FACTOR_ONLY_STEP_UP_PURPOSES.contains(&purpose))
        && !matches!(spent.method.as_deref(), Some("passkey" | "totp"))
    {
        tracing::warn!(user_id = %user_id, purpose, "step-up proof without an anchored method refused");
        return Err(required());
    }
    tracing::info!(user_id = %user_id, purpose, "step-up proof spent");
    Ok(spent)
}

/// [`spend_account_proof_in`] for an action that concerns one organization (removing its link):
/// the proof must also have been anchored for `org_id`, which `complete_step_up` recorded when it
/// minted it. A proof anchored for another organization, or minted before the column existed, is
/// `403 step_up_required`; the caller's transaction is then dropped, so the proof is not spent.
pub async fn spend_account_proof_for_org_in(
    state: &AppState,
    conn: &mut lullaby_storage::PgConnection,
    headers: &axum::http::HeaderMap,
    user_id: Uuid,
    session_id: Uuid,
    purpose: &str,
    org_id: Uuid,
) -> Result<lullaby_storage::SpentStepUpProof, ApiError> {
    let spent = spend_account_proof_in(state, conn, headers, user_id, session_id, purpose).await?;
    if spent.anchor_org_id != Some(org_id) {
        tracing::warn!(user_id = %user_id, purpose, "step-up proof anchored for another organization refused");
        return Err(ApiError::forbidden(
            "step_up_required",
            super::console_guard::STEP_UP_REQUIRED,
        ));
    }
    Ok(spent)
}

/// What [`spend_account_proof_for_org_in`] would accept, without spending the proof: the same
/// header, user, session, purpose, anchored method and organization, read with a `SELECT`.
/// `403 step_up_required` otherwise. For a handler that must not do costly work (a key
/// generation) for a caller whose proof the change will refuse; the change still spends it on its
/// own transaction, which decides.
pub async fn check_account_proof_for_org(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    user_id: Uuid,
    session_id: Uuid,
    purpose: &str,
    org_id: Uuid,
) -> Result<(), ApiError> {
    let required =
        || ApiError::forbidden("step_up_required", super::console_guard::STEP_UP_REQUIRED);
    let proof = headers
        .get(super::console_guard::STEP_UP_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|p| !p.is_empty() && p.len() <= 256)
        .ok_or_else(required)?;
    let found = state
        .storage
        .step_up_proofs()
        .peek_step_up_proof(
            &JwtService::hash_refresh_token(proof),
            user_id,
            session_id,
            purpose,
        )
        .await
        .map_err(ApiError::internal_from)?
        .ok_or_else(required)?;
    let anchored = !ANCHORED_STEP_UP_PURPOSES.contains(&purpose)
        || matches!(found.method.as_deref(), Some("passkey" | "totp"));
    if !anchored || found.anchor_org_id != Some(org_id) {
        return Err(required());
    }
    Ok(())
}

/// [`spend_account_proof_in`] on its own connection, for an action that has nothing else to
/// commit with it.
pub async fn spend_account_proof(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    user_id: Uuid,
    session_id: Uuid,
    purpose: &str,
) -> Result<lullaby_storage::SpentStepUpProof, ApiError> {
    let mut tx = state.storage.begin().await?;
    let spent =
        spend_account_proof_in(state, &mut tx, headers, user_id, session_id, purpose).await?;
    tx.commit().await.map_err(ApiError::internal_from)?;
    Ok(spent)
}

/// `403 step_up_required` that names the purpose the caller must step up for:
/// `{"error": "step_up_required", "message": "step_up_required", "purpose": "<purpose>"}`.
/// `error` is the value every client already matches; `purpose` tells it which proof to mint
/// with `POST /account/step-up` before it retries.
pub(crate) fn step_up_required_for(purpose: &'static str) -> ApiError {
    ApiError::coded(
        StatusCode::FORBIDDEN,
        super::console_guard::STEP_UP_REQUIRED,
        super::console_guard::STEP_UP_REQUIRED,
    )
    .with_field("purpose", purpose)
}

/// Whether the request carries a step-up proof header, however stale it may be. A request that
/// sends one is answered by it alone: a client holding a proof learns that it is stale.
pub(crate) fn sends_proof(headers: &axum::http::HeaderMap) -> bool {
    headers.contains_key(super::console_guard::STEP_UP_HEADER)
}

/// Spend the proof of the request for `purpose`, bound to the caller and the session of its
/// token ("sudo mode" for changing an authentication factor, a password or a passkey). Always
/// on: unlike the console guard it does not follow `console_step_up_required`. `403
/// step_up_required` with the `purpose` in the body when there is none, or it is another
/// user's or session's, another purpose's, expired or already spent.
pub(crate) async fn spend_factor_change_proof(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    user_id: Uuid,
    claims: Option<&Claims>,
    purpose: &'static str,
) -> Result<(), ApiError> {
    let session_id = claims
        .and_then(|c| c.sid.as_deref())
        .and_then(|sid| Uuid::parse_str(sid).ok())
        .ok_or_else(|| step_up_required_for(purpose))?;
    spend_account_proof(state, headers, user_id, session_id, purpose)
        .await
        .map(|_| ())
        .map_err(|e| {
            if e.code() == super::console_guard::STEP_UP_REQUIRED {
                step_up_required_for(purpose)
            } else {
                e
            }
        })
}

#[derive(Debug, Deserialize)]
pub struct ConsumeRequest {
    pub proof_token: String,
    pub subject: Uuid,
    pub session_id: Uuid,
    pub purpose: String,
}

/// POST /internal/step-up/consume — spend a proof for the user, session and purpose of the
/// request a machine client is serving. `204` when it was valid and is now spent, `403` otherwise. A
/// proof made by an SSO-bound session answers `200 {"sso_org_id": "<uuid>"}` instead: the
/// organization it is for, which the caller must check against the action's.
pub async fn consume_step_up(
    State(state): State<AppState>,
    Json(request): Json<ConsumeRequest>,
) -> Result<Response, ApiError> {
    let token = request.proof_token.trim();
    if token.is_empty() || !state.config.step_up.allows(&request.purpose) {
        return Err(ApiError::forbidden(
            "proof_invalid",
            "Step-up proof invalid",
        ));
    }
    let spent = state
        .storage
        .step_up_proofs()
        .consume_step_up_proof_spent(
            &JwtService::hash_refresh_token(token),
            request.subject,
            request.session_id,
            &request.purpose,
        )
        .await
        .map_err(ApiError::internal_from)?;
    match spent {
        // A bound session's proof says which organization it is for, and a caller refuses it
        // for any other (design §A.5 part 4, Q7).
        Some(proof) if proof.sso_org_id.is_some() => Ok((
            StatusCode::OK,
            Json(serde_json::json!({ "sso_org_id": proof.sso_org_id })),
        )
            .into_response()),
        // Every other proof answers as it always did.
        Some(_) => Ok(StatusCode::NO_CONTENT.into_response()),
        None => Err(ApiError::forbidden(
            "proof_invalid",
            "Step-up proof invalid",
        )),
    }
}

#[cfg(test)]
mod tests {
    //! DB-backed: skipped without `LULLABY_TEST_DATABASE_URL`. The SMS and email providers are
    //! not reachable, so a code that verifies is covered by `reauth`'s tests; these cover the
    //! proof: purpose, session binding, one use, and the machine route.

    use axum::http::Method;
    use lullaby_common::step_up::valid_step_up_purpose;
    use lullaby_common::{UserRole, UserStatus};
    use serde_json::json;

    use super::*;
    use crate::middleware::suspension_tests::{call, make_user, session_token};
    use crate::test_support::{app_for, test_database_url, test_state};

    #[test]
    fn emergency_access_is_a_purpose() {
        assert!(valid_step_up_purpose("emergency_access"));
        assert!(!valid_step_up_purpose("anything_else"));
    }

    #[test]
    fn org_records_export_is_a_purpose() {
        assert!(valid_step_up_purpose("org_records_export"));
        assert!(!valid_step_up_purpose("org_records"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_proof_is_worthless_after_its_session_or_account_ends() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let user = make_user(&state, UserStatus::Active, UserRole::User).await;
        let proofs = state.storage.step_up_proofs();
        let expires = chrono::Utc::now() + chrono::Duration::minutes(5);

        // Live session, active account: spent once.
        let (_t, live) = session_token(&state, &user).await;
        proofs
            .insert_step_up_proof("hash-live", user.id, live, "org_records_export", expires)
            .await
            .unwrap();
        assert!(proofs
            .consume_step_up_proof("hash-live", user.id, live, "org_records_export")
            .await
            .unwrap());
        assert!(!proofs
            .consume_step_up_proof("hash-live", user.id, live, "org_records_export")
            .await
            .unwrap());

        // Wrong purpose.
        proofs
            .insert_step_up_proof("hash-purpose", user.id, live, "billing_refund", expires)
            .await
            .unwrap();
        assert!(!proofs
            .consume_step_up_proof("hash-purpose", user.id, live, "org_records_export")
            .await
            .unwrap());

        // Session revoked after the proof was minted.
        let (_t, revoked) = session_token(&state, &user).await;
        proofs
            .insert_step_up_proof(
                "hash-revoked",
                user.id,
                revoked,
                "org_records_export",
                expires,
            )
            .await
            .unwrap();
        state
            .storage
            .sessions()
            .revoke_session(revoked)
            .await
            .unwrap();
        assert!(!proofs
            .consume_step_up_proof("hash-revoked", user.id, revoked, "org_records_export")
            .await
            .unwrap());

        // An account that is not active.
        let suspended = make_user(&state, UserStatus::Suspended, UserRole::User).await;
        let (_t, sid) = session_token(&state, &suspended).await;
        proofs
            .insert_step_up_proof(
                "hash-suspended",
                suspended.id,
                sid,
                "org_records_export",
                expires,
            )
            .await
            .unwrap();
        assert!(!proofs
            .consume_step_up_proof("hash-suspended", suspended.id, sid, "org_records_export")
            .await
            .unwrap());

        let _ = state.storage.users().delete(user.id).await;
        let _ = state.storage.users().delete(suspended.id).await;
    }

    #[test]
    fn billing_purposes_are_purposes() {
        assert!(valid_step_up_purpose("billing_cancel"));
        assert!(valid_step_up_purpose("billing_refund"));
        assert!(!valid_step_up_purpose("billing"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unknown_purposes_and_missing_answers_are_refused() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let user = make_user(&state, UserStatus::Active, UserRole::User).await;
        let (token, _sid) = session_token(&state, &user).await;
        let app = app_for(state.clone()).await;

        let res = call(
            &app,
            Method::POST,
            "/account/step-up",
            &token,
            Some(json!({"purpose": "make_coffee", "method": "otp"})),
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());

        let res = call(
            &app,
            Method::POST,
            "/account/step-up",
            &token,
            Some(json!({"purpose": "emergency_access", "method": "passkey"})),
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());

        // A challenge id nobody issued is a failed proof, not a server error.
        let res = call(
            &app,
            Method::POST,
            "/account/step-up",
            &token,
            Some(json!({
                "purpose": "emergency_access",
                "method": "passkey",
                "challenge_id": "spk_unknown",
                "credential": {}
            })),
        )
        .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_app_purpose_from_config_is_minted_and_spent_like_a_built_in_one() {
        if test_database_url().is_none() {
            return;
        }
        let body = json!({
            "purpose": "payout_approve",
            "method": "passkey",
            "challenge_id": "spk_unknown",
            "credential": {}
        });
        // Unconfigured: an unknown purpose.
        let plain = test_state().await;
        let user = make_user(&plain, UserStatus::Active, UserRole::User).await;
        let (token, _sid) = session_token(&plain, &user).await;
        let app = app_for(plain.clone()).await;
        let res = call(
            &app,
            Method::POST,
            "/account/step-up",
            &token,
            Some(body.clone()),
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
        assert!(
            res.text().contains("Unknown step-up purpose"),
            "{}",
            res.text()
        );

        // Configured: the purpose is accepted and the proof is what decides.
        let state = crate::test_support::test_state_with(|c| {
            c.step_up.app_purposes = vec!["payout_approve".to_string()];
        })
        .await;
        let app = app_for(state.clone()).await;
        let (token, session) = session_token(&state, &user).await;
        let res = call(&app, Method::POST, "/account/step-up", &token, Some(body)).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());

        let proof = format!("spt_{}", Uuid::new_v4());
        state
            .storage
            .step_up_proofs()
            .insert_step_up_proof(
                &JwtService::hash_refresh_token(&proof),
                user.id,
                session,
                "payout_approve",
                Utc::now() + Duration::seconds(PROOF_TTL_SECS),
            )
            .await
            .unwrap();
        let subject = user.id;
        let consume = |state: AppState| {
            let proof = proof.clone();
            async move {
                consume_step_up(
                    State(state),
                    Json(ConsumeRequest {
                        proof_token: proof,
                        subject,
                        session_id: session,
                        purpose: "payout_approve".to_string(),
                    }),
                )
                .await
                .map(|response| response.status())
                .map_err(|e| e.status())
            }
        };
        assert_eq!(consume(plain.clone()).await, Err(StatusCode::FORBIDDEN));
        assert_eq!(consume(state.clone()).await, Ok(StatusCode::NO_CONTENT));
        assert_eq!(consume(state).await, Err(StatusCode::FORBIDDEN));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_proof_is_spent_once_for_its_own_user_session_and_purpose() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let user = make_user(&state, UserStatus::Active, UserRole::User).await;
        let (_token, session) = session_token(&state, &user).await;
        let proof = format!("spt_{}", Uuid::new_v4());
        let proof = proof.as_str();
        state
            .storage
            .step_up_proofs()
            .insert_step_up_proof(
                &JwtService::hash_refresh_token(proof),
                user.id,
                session,
                "emergency_access",
                Utc::now() + Duration::seconds(PROOF_TTL_SECS),
            )
            .await
            .unwrap();
        let consume = |subject: Uuid, session: Uuid, purpose: &str| {
            let state = state.clone();
            let purpose = purpose.to_string();
            let proof = proof.to_string();
            async move {
                consume_step_up(
                    State(state),
                    Json(ConsumeRequest {
                        proof_token: proof,
                        subject,
                        session_id: session,
                        purpose,
                    }),
                )
                .await
                .map(|response| response.status())
                .map_err(|e| e.status())
            }
        };
        assert_eq!(
            consume(user.id, session, "account_delete").await,
            Err(StatusCode::FORBIDDEN),
            "wrong purpose spent it"
        );
        assert_eq!(
            consume(user.id, Uuid::new_v4(), "emergency_access").await,
            Err(StatusCode::FORBIDDEN),
            "another session spent it"
        );
        assert_eq!(
            consume(Uuid::new_v4(), session, "emergency_access").await,
            Err(StatusCode::FORBIDDEN),
            "another user spent it"
        );
        assert_eq!(
            consume(user.id, session, "emergency_access").await,
            Ok(StatusCode::NO_CONTENT)
        );
        assert_eq!(
            consume(user.id, session, "emergency_access").await,
            Err(StatusCode::FORBIDDEN),
            "spent twice"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_machine_client_spends_a_proof_with_its_token() {
        use axum::{body::Body, http::header, http::Request};

        if test_database_url().is_none() {
            return;
        }
        const SECRET: &str = crate::test_http::TEST_MACHINE_SECRET;
        let state = test_state().await;
        let client = crate::test_http::machine_client();
        state.storage.clients().upsert(&client).await.unwrap();
        state.jwt_service.add_expected_audience(&client.id);
        let app = app_for(state.clone()).await;

        let token_req = Request::builder()
            .method(Method::POST)
            .uri("/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=client_credentials&client_id=test-machine&client_secret={SECRET}&scope=internal%3Astep_up"
            )))
            .unwrap();
        let res = crate::test_support::send(&app, token_req).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let machine = res.json()["access_token"].as_str().unwrap().to_string();

        let user = make_user(&state, UserStatus::Active, UserRole::User).await;
        let (_token, session) = session_token(&state, &user).await;
        let proof = format!("spt_{}", Uuid::new_v4());
        state
            .storage
            .step_up_proofs()
            .insert_step_up_proof(
                &JwtService::hash_refresh_token(&proof),
                user.id,
                session,
                "emergency_access",
                Utc::now() + Duration::seconds(PROOF_TTL_SECS),
            )
            .await
            .unwrap();
        let body = json!({
            "proof_token": proof,
            "subject": user.id,
            "session_id": session,
            "purpose": "emergency_access"
        });
        let res = call(
            &app,
            Method::POST,
            "/internal/step-up/consume",
            &machine,
            Some(body.clone()),
        )
        .await;
        assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
        let res = call(
            &app,
            Method::POST,
            "/internal/step-up/consume",
            &machine,
            Some(body),
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "spent twice");
    }

    /// A full passkey ceremony with a software authenticator: register through the real
    /// handlers, step up with the passkey, and answer the same challenge again. Needs the test
    /// database and Redis (the challenge is claimed atomically in the cache).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_passkey_proves_presence_once_per_challenge() {
        use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};
        if test_database_url().is_none() {
            return;
        }
        let Some(redis) = crate::test_support::test_redis().await else {
            eprintln!("skipped: no Redis");
            return;
        };
        let state = crate::test_support::test_state_with_cache(redis.cache.clone(), |_| {}).await;
        let user = make_user(&state, UserStatus::Active, UserRole::User).await;
        let (token, session) = session_token(&state, &user).await;
        let claims = state.jwt_service.verify_access_token(&token).unwrap();
        let origin = webauthn_rs::prelude::Url::parse("http://localhost:3005").unwrap();

        let Json(reg) = super::super::passkey::passkey_register_start(
            State(state.clone()),
            Extension(user.id),
            axum::http::HeaderMap::new(),
            None,
            None,
        )
        .await
        .unwrap();
        let mut authenticator = WebauthnAuthenticator::new(SoftPasskey::new(true));
        let created = authenticator
            .do_registration(
                origin.clone(),
                serde_json::from_value(reg.challenge).unwrap(),
            )
            .unwrap();
        let _added = super::super::passkey::passkey_register_finish(
            State(state.clone()),
            Extension(user.id),
            None,
            None,
            Json(super::super::passkey::PasskeyFinishRequest {
                session_id: reg.session_id,
                name: "Soft key".into(),
                credential: serde_json::to_value(&created).unwrap(),
            }),
        )
        .await
        .unwrap();

        let Json(start) = start_step_up_passkey(State(state.clone()), Extension(user.id))
            .await
            .unwrap();
        let assertion = authenticator
            .do_authentication(
                origin,
                serde_json::from_value(start.challenge.clone()).unwrap(),
            )
            .unwrap();
        let request = |challenge_id: &str| StepUpRequest {
            purpose: "emergency_access".into(),
            method: StepUpMethod::Passkey,
            request_id: None,
            otp: None,
            challenge_id: Some(challenge_id.into()),
            credential: Some(serde_json::to_value(&assertion).unwrap()),
            code: None,
            organization_id: None,
        };
        let (status, Json(proof)) = complete_step_up(
            State(state.clone()),
            Extension(user.id),
            Extension(claims.clone()),
            Json(request(&start.challenge_id)),
        )
        .await
        .unwrap();
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(proof.purpose, "emergency_access");

        // The proof is bound to this session and purpose.
        let spent = state
            .storage
            .step_up_proofs()
            .consume_step_up_proof(
                &JwtService::hash_refresh_token(&proof.proof_token),
                user.id,
                session,
                "emergency_access",
            )
            .await
            .unwrap();
        assert!(spent);

        // The same challenge cannot be answered twice.
        let again = complete_step_up(
            State(state.clone()),
            Extension(user.id),
            Extension(claims),
            Json(request(&start.challenge_id)),
        )
        .await;
        assert_eq!(
            again.err().map(|e| e.status()),
            Some(StatusCode::UNAUTHORIZED)
        );
        let _ = state.storage.users().delete(user.id).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_consume_route_needs_the_machine_scope() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let user = make_user(&state, UserStatus::Active, UserRole::User).await;
        let (token, _sid) = session_token(&state, &user).await;
        let app = app_for(state.clone()).await;
        // A person's token is not a service token.
        let res = call(
            &app,
            Method::POST,
            "/internal/step-up/consume",
            &token,
            Some(json!({
                "proof_token": "spt_x",
                "subject": Uuid::new_v4(),
                "session_id": Uuid::new_v4(),
                "purpose": "emergency_access"
            })),
        )
        .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    }
}
