//! Unified OTP handlers
//!
//! POST /otp/send  — Send OTP to phone via SMS
//! POST /otp/verify — Verify OTP and return tokens
//!
//! These are the "v2" endpoints used by treato-mobile. The older
//! `/phone/otp/request` and `/phone/otp/verify` remain for backward
//! compatibility (treato-clinic-mobile uses them).

use super::org_sign_in::{require_org_sign_in_by_phone, SignInError};
use axum::http::HeaderMap;
use axum::{extract::State, http::StatusCode, Json};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use treato_auth_core::JwtService;
use treato_common::OtpAction;
use treato_storage::device_info_from_headers;
use uuid::Uuid;

use super::adaptive_mfa::SignInContext;
use super::mfa_policy::{passwordless_second_factor, SignInOutcome};
use super::proven_identifier::ClaimAnswer;
use super::register::ErrorResponse;
use crate::protection::{self, Ctx, Who};
use crate::AppState;
use treato_common::ClaimName;

// ============================================================================
// POST /otp/send
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct OtpSendRequest {
    /// Phone number in E.164 format (e.g. +919876543210)
    pub identifier: String,
    /// Turnstile token; required when the sign-in experience enables captcha.
    #[serde(default)]
    pub captcha_token: Option<String>,
    /// Registered native client id; lets first-party native apps skip the captcha.
    #[serde(default)]
    pub client_id: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct OtpSendResponse {
    pub request_id: String,
    pub message: String,
}

/// Send OTP to a phone number.
///
/// POST /otp/send
/// One SMS budget per phone number, shared by every route that texts a code to a number the
/// caller typed (`/otp/send`, `/reset-password/initiate`): 10 per 5 minutes.
pub(crate) const SMS_BUDGET_WINDOW_SECS: u64 = 300;
pub(crate) const SMS_BUDGET_PER_WINDOW: u32 = 10;

pub(crate) fn sms_budget_key(phone: &str) -> String {
    format!("otp_phone:{phone}")
}

#[utoipa::path(
    post,
    path = "/otp/send",
    tag = "Sign in",
    operation_id = "otp_send",
    request_body = OtpSendRequest,
    responses(
        (status = 200, description = "Success", body = OtpSendResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 429, description = "Too many requests", body = crate::openapi::ApiErrorPlain),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain),
        (status = 503, description = "Unavailable", body = crate::openapi::ApiErrorPlain)
    )
)]
pub async fn otp_send(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut req): Json<OtpSendRequest>,
) -> Result<Json<OtpSendResponse>, (StatusCode, Json<ErrorResponse>)> {
    req.identifier = phone_input(&req.identifier);
    super::sign_in_experience::require_captcha(
        &state,
        &headers,
        req.client_id.as_deref(),
        req.captcha_token.as_deref(),
    )
    .await
    .map_err(super::sign_in_experience::plain_error)?;
    super::sign_in_experience::require_method(
        &state,
        super::sign_in_experience::Method::Code(super::sign_in_experience::Identifier::Phone),
    )
    .await
    .map_err(super::sign_in_experience::plain_error)?;
    let phone = req.identifier.trim().to_string();

    // Must be a phone number (starts with +)
    if !phone.starts_with('+') {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Identifier must be a phone number in E.164 format (+919876543210)"
                    .to_string(),
            }),
        ));
    }

    if !is_valid_phone(&phone) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Invalid phone number format".to_string(),
            }),
        ));
    }

    // Many wrong codes for this number make the next send wait (S4); a send is never refused.
    protection::precheck_send(&state, Who::Identifier(&phone)).await;

    if !state.sms_service.is_enabled() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: "Phone authentication is not configured".to_string(),
            }),
        ));
    }

    // Per-phone rate limiting
    {
        let phone_key = sms_budget_key(&phone);
        let (allowed, _) = state
            .storage
            .audit()
            .check_email_rate_limit(&phone_key, SMS_BUDGET_WINDOW_SECS, SMS_BUDGET_PER_WINDOW)
            .await
            .map_err(|e| {
                tracing::error!("Phone rate limit check failed: {}", e);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "Internal error".to_string(),
                    }),
                )
            })?;

        if !allowed {
            super::phone::audit_message_rate_limited(&state, "sms").await;
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                Json(ErrorResponse {
                    error: "Too many OTP requests. Please wait a few minutes.".to_string(),
                }),
            ));
        }
    }

    // Determine action (login vs register) — never reveal to caller
    let action = match state.storage.users().get_by_phone(&phone).await {
        Ok(Some(_)) => OtpAction::Login,
        _ => OtpAction::Register,
    };

    // Phone OTP is SMS-only. Legacy clients' channel fields are ignored. Counted against the
    // platform's SMS budget (a sign-in send is delayed at the ceiling, never refused).
    protection::count_send(&state, protection::Send::SignInSms).await;
    match state
        .sms_service
        .send_otp(&phone, action, state.config.security.otp_ttl_secs)
        .await
    {
        Ok(pending) => Ok(Json(OtpSendResponse {
            request_id: pending.request_id.to_string(),
            message: "If this phone number is valid, an OTP has been sent.".to_string(),
        })),
        // Send failures don't depend on whether an account exists, so the
        // real outcome is safe to return. Pretending success strands the
        // user on a code screen with nothing to verify.
        Err(e) if e == treato_auth_core::sms::OTP_STORAGE_UNAVAILABLE => {
            tracing::error!(phone = %phone_tail(&phone), "OTP send aborted: pending-OTP storage unavailable");
            Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: "Could not send code right now. Please try again shortly.".to_string(),
                }),
            ))
        }
        Err(e) if e.contains("(code: 4") => {
            tracing::error!(phone = %phone_tail(&phone), "OTP send rejected by provider: {}", e);
            Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "We couldn't send a code to this number. Check it and try again."
                        .to_string(),
                }),
            ))
        }
        Err(e) => {
            tracing::error!(phone = %phone_tail(&phone), "Failed to send OTP: {}", e);
            Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: "Could not send code right now. Please try again shortly.".to_string(),
                }),
            ))
        }
    }
}

// ============================================================================
// POST /otp/verify
// ============================================================================

#[derive(Deserialize, utoipa::ToSchema)]
pub struct OtpVerifyRequest {
    /// Phone number in E.164 format
    pub identifier: String,
    /// The OTP code. Not needed with `claim_token`: the ticket shows the code was right.
    #[serde(default)]
    pub code: Option<String>,
    /// OAuth client_id (for session tracking)
    #[serde(default)]
    pub client_id: Option<String>,
    /// Which app is making this request (for per-app session limits)
    /// Falls back to client_id if not provided (backward compat)
    #[serde(default)]
    pub app_source: Option<String>,
    /// The ticket of a `409 identity_claim_required` answer, sent back with `claim`.
    #[serde(default)]
    pub claim_token: Option<String>,
    /// The answer to "Is this you?": `yes` or `no`. Read only with `claim_token`.
    #[serde(default)]
    pub claim: Option<ClaimChoice>,
}

/// The answer to "A clinic registered records for <first name> with this number. Is this you?".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ClaimChoice {
    Yes,
    No,
}

/// `409` from `POST /otp/verify` when the code was right and a clinic registered the number for a
/// patient. Nothing changed; post the ticket back with `claim`.
// `Debug` is written by hand below: it hides the name and the ticket.
#[derive(Serialize, utoipa::ToSchema)]
pub struct IdentityClaimRequired {
    /// A sentence for a client that does not know `code`.
    pub error: String,
    /// Always `identity_claim_required`.
    pub code: String,
    /// The first name the clinic typed; empty when it typed none.
    pub first_name: String,
    /// Single use, bound to this number and this patient.
    pub claim_token: String,
    /// Seconds the ticket is valid.
    pub expires_in: u64,
}

const REDACTED: &str = "<redacted>";

// Hand-written `Debug`: a phone, an OTP code, a name or a claim ticket never reaches a log
// through `{:?}`.
impl std::fmt::Debug for OtpVerifyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OtpVerifyRequest")
            .field("identifier", &REDACTED)
            .field("code", &self.code.as_ref().map(|_| REDACTED))
            .field("client_id", &self.client_id)
            .field("app_source", &self.app_source)
            .field("claim_token", &self.claim_token.as_ref().map(|_| REDACTED))
            .field("claim", &self.claim)
            .finish()
    }
}

impl std::fmt::Debug for IdentityClaimRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityClaimRequired")
            .field("error", &self.error)
            .field("code", &self.code)
            .field("first_name", &REDACTED)
            .field("claim_token", &REDACTED)
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

/// How long a claim ticket is valid.
pub(super) const CLAIM_TICKET_TTL_SECS: u64 = 300;
/// The answer of a route other than `/otp/verify`, and of `/otp/verify` to a client that is not
/// Treato Health, when a placeholder holds the number.
pub(super) const CLAIM_IN_TREATO_HEALTH: &str = "A clinic registered this number for a patient. \
    To continue, open the Treato Health app and sign in once, then try again.";
/// The sentence an old Treato Health build shows for the 409.
const CLAIM_UPDATE_TREATO_HEALTH: &str =
    "A clinic registered records with this number. Update Treato Health to continue.";
/// A missing, used, expired or mismatched claim ticket.
pub(super) const CLAIM_TICKET_REFUSED: &str = "That took too long. Request a new code.";

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct OtpVerifyResponse {
    pub user_id: String,
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub is_new_user: bool,
    pub session_id: String,
}

/// Verify OTP and return tokens.
///
/// POST /otp/verify
///
/// This endpoint looks up the most recent pending OTP for the given phone
/// number so the caller doesn't need to track `request_id`.
///
/// When a clinic registered the number for a patient, a right code answers `409` with
/// `code: identity_claim_required`, the first name the clinic typed and a `claim_token` (300
/// seconds, single use). Post the same `identifier` with `claim_token` and `claim` (`yes` or `no`,
/// no `code`): `yes` signs in to the clinic's record, `no` to a new account. A used, expired or
/// mismatched ticket is `400`.
#[utoipa::path(
    post,
    path = "/otp/verify",
    tag = "Sign in",
    operation_id = "otp_verify",
    request_body = OtpVerifyRequest,
    responses(
        (status = 200, description = "Success", body = SignInOutcome<OtpVerifyResponse>),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 401, description = "Unauthorized", body = crate::openapi::ApiErrorPlain),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain),
        (status = 403, description = "Refused", body = crate::handlers::org_sign_in::OrgSignInRefusal),
        (status = 409, description = "A clinic registered this number for a patient: ask whether this is the person, then post `claim_token` with `claim`", body = IdentityClaimRequired),
        (status = 429, response = crate::openapi::EmptyRefusal)
    )
)]
pub async fn otp_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut req): Json<OtpVerifyRequest>,
) -> Result<Json<SignInOutcome<OtpVerifyResponse>>, SignInError> {
    req.identifier = phone_input(&req.identifier);
    let phone = req.identifier.trim().to_string();

    if !phone.starts_with('+') || !is_valid_phone(&phone) {
        return Err(SignInError::from((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Invalid phone number".to_string(),
            }),
        )));
    }

    // A right code, or a claim ticket (the proof a right code was given) with the answer.
    let answer = match (req.claim_token.as_deref(), req.code.as_deref()) {
        (Some(token), _) => {
            // "No" creates an account: the creation limit is checked before the ticket is
            // consumed, so a 429 leaves the ticket usable and the placeholder untouched.
            if req.claim == Some(ClaimChoice::No) {
                check_account_creation_limit(&state, &headers).await?;
            }
            redeem_claim_ticket(&state, &phone, token, req.claim).await?
        }
        (None, Some(code)) => {
            check_code(&state, &headers, &phone, code).await?;
            ClaimAnswer::Unasked
        }
        (None, None) => return Err(plain(StatusCode::BAD_REQUEST, "Invalid OTP code")),
    };

    sign_in_proven(&state, &headers, &req, &phone, answer).await
}

/// The rest of `/otp/verify` once the phone is proven (a right code, or a claim ticket with the
/// answer): settle and resolve the account, ask the claim question when a clinic registered the
/// number, then the organization, second-factor and session steps.
pub(super) async fn sign_in_proven(
    state: &AppState,
    headers: &HeaderMap,
    req: &OtpVerifyRequest,
    phone: &str,
    answer: ClaimAnswer,
) -> Result<Json<SignInOutcome<OtpVerifyResponse>>, SignInError> {
    // Resolve user (same logic as phone.rs verify_otp)
    let phone_normalized = phone.to_string();
    let (user, is_new) =
        match resolve_or_create_user_answering(state, phone, &phone_normalized, headers, answer)
            .await
        {
            Ok(found) => found,
            Err(Resolve::Refused(status, body)) => return Err(SignInError::from((status, body))),
            Err(Resolve::ClaimStale) => {
                return Err(plain(StatusCode::BAD_REQUEST, CLAIM_TICKET_REFUSED))
            }
            Err(Resolve::ClaimRequired {
                placeholder_id,
                first_name,
            }) => {
                let sentence = if names_treato_health(req) {
                    CLAIM_UPDATE_TREATO_HEALTH
                } else {
                    CLAIM_IN_TREATO_HEALTH
                };
                return Err(
                    claim_required(state, phone, placeholder_id, first_name, sentence).await,
                );
            }
        };
    require_org_sign_in_by_phone(state, &user, phone).await?;
    let step = passwordless_second_factor(
        state,
        &user,
        &SignInContext::from_headers(headers, treato_common::amr::method::SMS),
    )
    .await?;
    if let Some(challenge) = step.challenge {
        return Ok(Json(SignInOutcome::MfaRequired(Box::new(challenge))));
    }
    let adaptive = step.adaptive;

    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let ip = super::login::extract_ip(headers);
    let dn = headers.get("x-device-name").and_then(|v| v.to_str().ok());
    let dos = headers.get("x-device-os").and_then(|v| v.to_str().ok());

    if super::login::uses_health_direct_session(req.client_id.as_deref()) {
        let (access_token, refresh_token, expires_in, session_id) =
            super::login::issue_health_direct_tokens(
                state,
                &user,
                ua,
                &ip,
                dn,
                dos,
                Some(vec!["sms".to_string()]),
            )
            .await?;
        super::login::fire_login_events_with(
            state,
            &user,
            super::login::LoginEvent::new(
                &ip,
                ua,
                treato_common::LoginMethod::PhoneOtp,
                req.client_id.as_deref(),
                Some("health"),
            )
            .flagged(adaptive),
        )
        .await;
        return Ok(Json(SignInOutcome::Tokens(OtpVerifyResponse {
            user_id: user.id.to_string(),
            access_token,
            refresh_token,
            token_type: "Bearer".to_string(),
            expires_in,
            is_new_user: is_new,
            session_id,
        })));
    }

    // Create tokens
    let treato_claims = super::claims::build_treato_claims_for_session(
        state,
        &crate::handlers::claims::ClaimsRequest::new(
            user.id,
            &crate::sso_binding::SessionBinding::fresh_sign_in(),
        )
        .client(req.client_id.as_deref()),
    )
    .await;

    let session_id = uuid::Uuid::new_v4();
    let access_token = state
        .jwt_service
        .create_access_token_with_session(
            user.id,
            user.token_email(),
            user.name.as_deref(),
            Some(phone),
            Some(true),
            treato_claims,
            req.client_id.as_deref(),
            session_id,
        )
        .map_err(|e| {
            tracing::error!("Failed to create access token: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to create session".to_string(),
                }),
            )
        })?;

    let refresh_token = state.jwt_service.create_refresh_token();
    let refresh_token_hash = JwtService::hash_refresh_token(&refresh_token);

    let device = device_info_from_headers(ua, dn, dos);
    let geo = state.geoip.lookup(&ip);

    // Enforce per-app session limits
    // Use app_source if provided, fall back to client_id for backward compat
    let app_source =
        super::login::effective_app_source(req.app_source.as_deref(), req.client_id.as_deref())
            .to_string();
    super::login::enforce_session_limit_for_app(state, user.id, &app_source).await;

    let mut session =
        super::login::new_session(state, user.id, refresh_token_hash, req.client_id.as_deref())
            .await
            .with_metadata(Some(ua.to_string()), Some(ip.to_string()))
            .with_app_source(Some(app_source.clone()), req.client_id.clone())
            .with_device_info(
                device.device_name,
                device.device_type,
                device.os,
                device.browser,
            )
            .with_geo_info(
                geo.as_ref().and_then(|g| g.country.clone()),
                geo.as_ref().and_then(|g| g.country_code.clone()),
                geo.as_ref().and_then(|g| g.city.clone()),
            )
            // The phone that received the code is the factor that signed this session in (design §A.9).
            .with_auth_factor_ref(
                super::factor_anchor::phone_factor_ref(state, phone, user.id).await,
            );
    session.id = session_id;

    state
        .storage
        .sessions()
        .create(&session)
        .await
        .map_err(|e| {
            tracing::error!("Failed to create session: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to create session".to_string(),
                }),
            )
        })?;

    tracing::info!(user_id = %user.id, session_id = %session.id, "User logged in via unified OTP");

    super::login::fire_login_events_with(
        state,
        &user,
        super::login::LoginEvent::new(
            &ip,
            ua,
            treato_common::LoginMethod::PhoneOtp,
            req.client_id.as_deref(),
            req.app_source.as_deref().or(req.client_id.as_deref()),
        )
        .flagged(adaptive),
    )
    .await;

    Ok(Json(SignInOutcome::Tokens(OtpVerifyResponse {
        user_id: user.id.to_string(),
        access_token,
        refresh_token,
        token_type: "Bearer".to_string(),
        expires_in: state.config.jwt.access_token_ttl_secs,
        is_new_user: is_new,
        session_id: session.id.to_string(),
    })))
}

// ============================================================================
// Helpers
// ============================================================================

/// A plain `{"error": message}` refusal of `/otp/verify`.
fn plain(status: StatusCode, message: &str) -> SignInError {
    SignInError::from((
        status,
        Json(ErrorResponse {
            error: message.to_string(),
        }),
    ))
}

/// Whether the caller is Treato Health (`client_id` or `app_source`).
fn names_treato_health(req: &OtpVerifyRequest) -> bool {
    super::login::uses_health_direct_session(req.client_id.as_deref())
        || matches!(req.app_source.as_deref(), Some("health" | "treato-health"))
}

/// Check the 6-digit code against the pending SMS code for `phone`: `Ok` when it is right.
async fn check_code(
    state: &AppState,
    headers: &HeaderMap,
    phone: &str,
    code: &str,
) -> Result<(), SignInError> {
    let code = code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SignInError::from((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Invalid OTP code".to_string(),
            }),
        )));
    }

    // Find the pending OTP for this phone by scanning pending map.
    // The unified endpoint doesn't require request_id — it finds the latest
    // pending OTP for the phone number.
    let pending = state.sms_service.find_pending_by_phone(phone).await;

    let request_id = match pending {
        Some(p) => p.request_id.to_string(),
        None => {
            tracing::warn!(phone = %phone_tail(phone), "OTP verify: no pending OTP (expired, never stored, or phone mismatch)");
            return Err(SignInError::from((
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "No active code for this number. Request a new one.".to_string(),
                }),
            )));
        }
    };

    // Verify via SmsService
    let ctx = Ctx::new(state, headers, None);
    let verified = match state
        .sms_service
        .verify_otp(
            &request_id,
            phone,
            code,
            &[OtpAction::Login, OtpAction::Register],
        )
        .await
    {
        Ok(verified) => verified,
        Err(e) => {
            tracing::warn!(phone = %phone_tail(phone), "OTP verification failed: {}", e);
            if is_wrong_code(&e) {
                protection::code_failed(state, &ctx, Who::Identifier(phone)).await;
            }
            return Err(SignInError::from((
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: client_safe_verify_error(&e).to_string(),
                }),
            )));
        }
    };

    if !verified {
        protection::code_failed(state, &ctx, Who::Identifier(phone)).await;
        let client_ip = super::login::extract_ip(headers);
        let user_agent = super::login::extract_ua(headers);
        let attempt = treato_common::LoginAttempt::failure(
            phone,
            treato_common::LoginFailureReason::InvalidCredentials,
            &client_ip,
            &user_agent,
        )
        .with_login_method(treato_common::LoginMethod::PhoneOtp);
        let _ = state.storage.audit().record_login(&attempt).await;

        return Err(SignInError::from((
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Invalid OTP code".to_string(),
            }),
        )));
    }

    Ok(())
}

/// Redeem a claim ticket for `phone` with the person's answer: consumed in one statement, so of
/// two requests with one ticket exactly one gets past this. A ticket without an answer is `400`;
/// a missing, used, expired or mismatched one is `400` [`CLAIM_TICKET_REFUSED`].
async fn redeem_claim_ticket(
    state: &AppState,
    phone: &str,
    token: &str,
    claim: Option<ClaimChoice>,
) -> Result<ClaimAnswer, SignInError> {
    let Some(choice) = claim else {
        return Err(plain(
            StatusCode::BAD_REQUEST,
            "Answer whether this is you to continue.",
        ));
    };
    if token.is_empty() || token.len() > 128 {
        return Err(plain(StatusCode::BAD_REQUEST, CLAIM_TICKET_REFUSED));
    }
    let ticket = state
        .storage
        .placeholders()
        .consume_ticket(token, phone)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "claim ticket consume failed");
            plain(
                StatusCode::SERVICE_UNAVAILABLE,
                "Could not verify the code right now. Please try again shortly.",
            )
        })?;
    let Some(ticket) = ticket else {
        tracing::info!(phone = %phone_tail(phone), "claim ticket refused (unknown, used, expired or another number)");
        return Err(plain(StatusCode::BAD_REQUEST, CLAIM_TICKET_REFUSED));
    };
    Ok(match choice {
        ClaimChoice::Yes => ClaimAnswer::Yes(ticket.user_id),
        ClaimChoice::No => ClaimAnswer::No(ticket.user_id),
    })
}

/// The `409 identity_claim_required` answer: a fresh ticket bound to `phone` and the placeholder,
/// and the first name the desk typed. Nothing else changed. A ticket that cannot be stored is a
/// `503` (the code is spent; the person requests a new one).
async fn claim_required(
    state: &AppState,
    phone: &str,
    placeholder_id: Uuid,
    first_name: ClaimName,
    sentence: &str,
) -> SignInError {
    let ticket = state
        .storage
        .placeholders()
        .issue_ticket(
            phone,
            placeholder_id,
            std::time::Duration::from_secs(CLAIM_TICKET_TTL_SECS),
        )
        .await;
    match ticket {
        Ok(claim_token) => {
            tracing::info!(user_id = %placeholder_id, "phone proved; asked whether a clinic-registered patient is the person");
            SignInError::ClaimRequired(Box::new(IdentityClaimRequired {
                error: sentence.to_string(),
                code: "identity_claim_required".to_string(),
                first_name: first_name.into_inner(),
                claim_token,
                expires_in: CLAIM_TICKET_TTL_SECS,
            }))
        }
        Err(e) => {
            tracing::error!(error = %e, user_id = %placeholder_id, "could not store a claim ticket");
            plain(
                StatusCode::SERVICE_UNAVAILABLE,
                "Could not verify the code right now. Please try again shortly.",
            )
        }
    }
}

/// A phone number as typed, in the form it is stored and looked up in: `+` and digits, with
/// spaces, dashes, dots and brackets dropped, so "+91 98765-43210" and "+919876543210" are one
/// account. Anything else is returned trimmed for [`is_valid_phone`] to refuse.
pub(crate) fn phone_input(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some(rest) = trimmed.strip_prefix('+') else {
        return trimmed.to_string();
    };
    if !rest
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, ' ' | '-' | '.' | '(' | ')'))
    {
        return trimmed.to_string();
    }
    let digits: String = rest.chars().filter(char::is_ascii_digit).collect();
    format!("+{digits}")
}

/// An E.164 number: `+` then 10 to 15 digits and nothing else (run [`phone_input`] first).
pub(crate) fn is_valid_phone(phone: &str) -> bool {
    let Some(digits) = phone.strip_prefix('+') else {
        return false;
    };
    if !digits.bytes().all(|b| b.is_ascii_digit()) || !(10..=15).contains(&digits.len()) {
        return false;
    }
    // Indian mobiles: +91 then exactly 10 digits starting 6-9.
    // (Country codes are prefix-free, so a leading 91 is always India.)
    match digits.strip_prefix("91") {
        Some(local) => local.len() == 10 && local.starts_with(['6', '7', '8', '9']),
        None => true,
    }
}

/// Why [`resolve_or_create_user_answering`] found no account to sign in.
pub(super) enum Resolve {
    /// An answer in the `{"error": ...}` shape (suspended, rate limited, internal).
    Refused(StatusCode, Json<ErrorResponse>),
    /// A clinic-registered placeholder holds the number and the person was not asked yet.
    ClaimRequired {
        placeholder_id: Uuid,
        first_name: ClaimName,
    },
    /// The answer's placeholder no longer holds the number. Nothing changed.
    ClaimStale,
}

impl From<(StatusCode, Json<ErrorResponse>)> for Resolve {
    fn from((status, body): (StatusCode, Json<ErrorResponse>)) -> Self {
        Self::Refused(status, body)
    }
}

/// Resolve an existing user by phone or create a new one, never asking the claim question: a
/// placeholder holding the number is refused with `409` and [`CLAIM_IN_TREATO_HEALTH`]. What
/// `/otp/verify` did before placeholder identities; the tests that drive a code sign-in below the
/// SMS provider call it.
#[cfg(test)]
pub(super) async fn resolve_or_create_user(
    state: &AppState,
    phone: &str,
    phone_normalized: &str,
    headers: &HeaderMap,
) -> Result<(treato_common::User, bool), (StatusCode, Json<ErrorResponse>)> {
    match resolve_or_create_user_answering(
        state,
        phone,
        phone_normalized,
        headers,
        ClaimAnswer::Unasked,
    )
    .await
    {
        Ok(found) => Ok(found),
        Err(Resolve::Refused(status, body)) => Err((status, body)),
        Err(Resolve::ClaimRequired { .. } | Resolve::ClaimStale) => Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: CLAIM_IN_TREATO_HEALTH.to_string(),
            }),
        )),
    }
}

/// [`resolve_or_create_user`] with the person's answer to the claim question (placeholder
/// identities A4, A5). For "No" the caller ([`otp_verify`]) checked the account-creation limit
/// before it consumed the ticket, so a `429` left the ticket and the placeholder as they were;
/// the limit is not counted a second time here.
pub(super) async fn resolve_or_create_user_answering(
    state: &AppState,
    phone: &str,
    phone_normalized: &str,
    headers: &HeaderMap,
    answer: ClaimAnswer,
) -> Result<(treato_common::User, bool), Resolve> {
    let creation_counted = matches!(answer, ClaimAnswer::No(_));

    // 0. Settle who owns the number before looking it up: no unproven claim may answer.
    super::proven_identifier::settle_proven(
        state,
        headers,
        treato_common::CredentialType::Phone,
        phone,
        phone_normalized,
        answer,
    )
    .await
    .map_err(|e| match e {
        treato_common::Error::ClaimRequired {
            placeholder_id,
            first_name,
        } => Resolve::ClaimRequired {
            placeholder_id,
            first_name,
        },
        treato_common::Error::ClaimStale => Resolve::ClaimStale,
        e => {
            tracing::error!("settle proven phone failed: {}", e);
            Resolve::Refused(
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".to_string(),
                }),
            )
        }
    })?;

    // 1. Check credential store
    match state
        .storage
        .credentials()
        .find_verified(treato_common::CredentialType::Phone, phone_normalized)
        .await
    {
        Ok(Some(cred)) => {
            match state.storage.users().get(cred.user_id).await {
                Ok(Some(user)) => {
                    // A suspended or deleted account gets no session from a valid code.
                    let mut user = refuse_inactive(user)?;
                    user.last_login = Some(Utc::now());
                    user.failed_login_attempts = 0;
                    user.locked_until = None;
                    let _ = state.storage.users().update(&user).await;
                    return Ok((user, false));
                }
                _ => {
                    return Err(Resolve::Refused(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ErrorResponse {
                            error: "Internal error".to_string(),
                        }),
                    ));
                }
            }
        }
        Ok(None) => { /* fall through to legacy + new user */ }
        Err(e) => {
            tracing::error!("Credential store error: {}", e);
            return Err(Resolve::Refused(
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".to_string(),
                }),
            ));
        }
    }

    // 2. Legacy: check users.phone column
    match state.storage.users().get_by_phone(phone).await {
        Ok(Some(user)) => {
            let mut user = refuse_inactive(user)?;
            // Migrate credential
            let cred = treato_common::Credential {
                id: Uuid::new_v4(),
                user_id: user.id,
                credential_type: treato_common::CredentialType::Phone,
                identifier: phone.to_string(),
                identifier_normalized: phone_normalized.to_string(),
                is_verified: true,
                verified_at: Some(Utc::now()),
                is_primary: true,
                metadata: serde_json::json!({}),
                created_at: Utc::now(),
                updated_at: Utc::now(),
                detached_at: None,
            };
            let _ = state.storage.credentials().create(&cred).await;
            user.last_login = Some(Utc::now());
            user.failed_login_attempts = 0;
            user.locked_until = None;
            let _ = state.storage.users().update(&user).await;
            Ok((user, false))
        }
        Ok(None) => {
            // 3. New user — rate limit account creation per IP (already counted for a "No").
            if !creation_counted {
                check_account_creation_limit(state, headers).await?;
            }

            let user = treato_common::User::new_with_phone(phone.to_string());
            state.storage.users().create(&user).await.map_err(|e| {
                tracing::error!("Failed to create user: {}", e);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "Failed to create account".to_string(),
                    }),
                )
            })?;

            let cred = treato_common::Credential {
                id: Uuid::new_v4(),
                user_id: user.id,
                credential_type: treato_common::CredentialType::Phone,
                identifier: phone.to_string(),
                identifier_normalized: phone_normalized.to_string(),
                is_verified: true,
                verified_at: Some(Utc::now()),
                is_primary: true,
                metadata: serde_json::json!({}),
                created_at: Utc::now(),
                updated_at: Utc::now(),
                detached_at: None,
            };
            let _ = state
                .storage
                .credentials()
                .create_phone(&cred, &super::factor_anchor::sms_signup_attachment())
                .await;
            tracing::info!(user_id = %user.id, "New user registered via unified OTP");
            super::phone::audit_registered(state, user.id, "sms").await;
            Ok((user, true))
        }
        Err(e) => {
            tracing::error!("Database error: {}", e);
            Err(Resolve::Refused(
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".to_string(),
                }),
            ))
        }
    }
}

/// Five new accounts an hour per client address (a code sign-up of an unknown number).
async fn check_account_creation_limit(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    let client_ip = super::login::extract_ip(headers);

    let creation_key = format!("account_create_ip:{}", client_ip);
    let (allowed, _) = state
        .storage
        .audit()
        .check_email_rate_limit(&creation_key, 3600, 5)
        .await
        .map_err(|e| {
            tracing::error!("Account creation rate limit check failed: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".to_string(),
                }),
            )
        })?;

    if !allowed {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(ErrorResponse {
                error: "Too many new accounts created. Please try again later.".to_string(),
            }),
        ));
    }
    Ok(())
}

/// Refuse a suspended (`403 account_suspended`) or deleted (`401`) account the way the auth
/// middleware does, in the `{"error": ...}` shape these handlers answer with.
pub(super) fn refuse_inactive(
    user: treato_common::User,
) -> Result<treato_common::User, (StatusCode, Json<ErrorResponse>)> {
    super::ensure_user_active(user).map_err(|e| {
        (
            e.status(),
            Json(ErrorResponse {
                error: e.message().to_string(),
            }),
        )
    })
}

/// `SmsService::verify_otp` returns plain strings. A few are written for the
/// caller; the rest wrap cache, serde or provider errors ("Cache error: ...",
/// "OTP validation failed: ..."). Only the known caller-facing texts are
/// returned as is; everything else becomes a fixed message.
pub(super) fn client_safe_verify_error(raw: &str) -> &'static str {
    match raw {
        "Invalid OTP code" => "Invalid OTP code",
        "OTP request not found or expired" => "OTP request not found or expired",
        "OTP has expired" => "OTP has expired",
        "Phone number mismatch" => "Phone number mismatch",
        "Too many attempts. Request a new code." => "Too many attempts. Request a new code.",
        _ => "Could not verify the code right now. Please try again shortly.",
    }
}

/// Whether a failed OTP check was a wrong code (or the guess that burned the code), as opposed to
/// a missing or expired request or an outage. Only a wrong code is counted by the protection
/// signals (`protection::code_failed`).
pub(super) fn is_wrong_code(raw: &str) -> bool {
    matches!(
        raw,
        "Invalid OTP code" | "Too many attempts. Request a new code."
    )
}

/// Last 4 digits only, for logs.
pub(crate) fn phone_tail(phone: &str) -> &str {
    &phone[phone.len().saturating_sub(4)..]
}

#[cfg(test)]
mod tests {
    use super::OtpVerifyRequest;
    use crate::test_support::{app_for, request_json, test_redis, test_state_with_cache};
    use axum::http::{Method, StatusCode};
    use treato_common::{OtpAction, PendingOtp};

    #[tokio::test(flavor = "multi_thread")]
    async fn a_code_sent_for_a_password_reset_does_not_sign_in() {
        let Some(redis) = test_redis().await else {
            eprintln!("skipped: no Redis (TREATO_TEST_REDIS_URL or redis-server)");
            return;
        };
        let state = test_state_with_cache(redis.cache.clone(), |c| {
            c.sms.enabled = true;
            c.sms.customer_id = "test-customer".into();
            c.sms.password = "test-password".into();
        })
        .await;
        let app = app_for(state).await;

        // A reset code is pending for this number, stored the way `send_otp` stores it.
        let phone = format!("+9198{:08}", rand::random::<u32>() % 100_000_000);
        let pending = PendingOtp::new(
            phone.clone(),
            OtpAction::PasswordReset,
            "mc-verification-id".into(),
            300,
        );
        let id = pending.request_id;
        let json = serde_json::to_string(&pending).unwrap();
        redis
            .cache
            .set(&format!("sms_otp:{id}"), &json, 300)
            .await
            .unwrap();
        redis
            .cache
            .set(&format!("sms_otp_phone:{phone}"), &id.to_string(), 300)
            .await
            .unwrap();

        let res = request_json(
            &app,
            Method::POST,
            "/otp/verify",
            &serde_json::json!({ "identifier": phone, "code": "123456" }),
        )
        .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
        assert_eq!(res.json()["error"], "OTP request not found or expired");
        // Refused before the provider and before the guess counter.
        assert_eq!(
            redis
                .cache
                .get(&format!("sms_otp_attempts:{id}"))
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_number_typed_with_spaces_is_the_same_number() {
        let Some(redis) = test_redis().await else {
            eprintln!("skipped: no Redis (TREATO_TEST_REDIS_URL or redis-server)");
            return;
        };
        let state = test_state_with_cache(redis.cache.clone(), |c| {
            c.sms.enabled = true;
            c.sms.customer_id = "test-customer".into();
            c.sms.password = "test-password".into();
        })
        .await;
        let app = app_for(state).await;

        // A sign-in code is pending for +9198XXXXXXXX, stored the way `send_otp` stores it.
        let local = rand::random::<u32>() % 100_000_000;
        let phone = format!("+9198{local:08}");
        let typed = format!("+91 98{:04}-{:04}", local / 10_000, local % 10_000);
        let pending = PendingOtp::new(
            phone.clone(),
            OtpAction::Login,
            "mc-verification-id".into(),
            300,
        );
        let id = pending.request_id;
        let json = serde_json::to_string(&pending).unwrap();
        redis
            .cache
            .set(&format!("sms_otp:{id}"), &json, 300)
            .await
            .unwrap();
        redis
            .cache
            .set(&format!("sms_otp_phone:{phone}"), &id.to_string(), 300)
            .await
            .unwrap();

        // The code check reaches that pending code: the guess is counted against it.
        let _ = request_json(
            &app,
            Method::POST,
            "/otp/verify",
            &serde_json::json!({ "identifier": typed, "code": "123456" }),
        )
        .await;
        assert_eq!(
            redis
                .cache
                .get(&format!("sms_otp_attempts:{id}"))
                .await
                .unwrap()
                .as_deref(),
            Some("1")
        );
    }

    #[test]
    fn typed_numbers_become_one_form() {
        use super::{is_valid_phone, phone_input};
        assert_eq!(phone_input(" +91 98765-43210 "), "+919876543210");
        assert_eq!(phone_input("+91 (98765) 43.210"), "+919876543210");
        assert!(is_valid_phone(&phone_input("+91 98765 43210")));
        assert!(!is_valid_phone(&phone_input("+91 98765 4321x")));
        assert!(!is_valid_phone(&phone_input("919876543210")));
        assert!(!is_valid_phone("+91 98765 43210"), "unformatted only");
    }

    #[test]
    fn phone_otp_selects_health_sessions_without_changing_mobile() {
        let health: OtpVerifyRequest = serde_json::from_value(serde_json::json!({
            "identifier": "+919876543210",
            "code": "000000",
            "client_id": "treato-health",
            "app_source": "health"
        }))
        .unwrap();
        let mobile: OtpVerifyRequest = serde_json::from_value(serde_json::json!({
            "identifier": "+919876543210",
            "code": "000000",
            "client_id": "treato-mobile",
            "app_source": "treato-mobile"
        }))
        .unwrap();

        assert!(super::super::login::uses_health_direct_session(
            health.client_id.as_deref()
        ));
        assert!(!super::super::login::uses_health_direct_session(
            mobile.client_id.as_deref()
        ));
    }

    #[test]
    fn verify_errors_from_internals_are_replaced() {
        for known in [
            "Invalid OTP code",
            "OTP has expired",
            "Too many attempts. Request a new code.",
        ] {
            assert_eq!(super::client_safe_verify_error(known), known);
        }
        for raw in [
            "Cache error: connection refused 10.0.0.4:6379",
            "Failed to deserialize OTP: expected value at line 1",
            "OTP validation failed: HTTP 500 from cpaas.messagecentral.com",
            "OTP storage not available",
        ] {
            let got = super::client_safe_verify_error(raw);
            assert_eq!(
                got,
                "Could not verify the code right now. Please try again shortly."
            );
        }
    }

    #[test]
    fn a_claim_question_never_prints_the_name_or_the_ticket() {
        let asked = super::IdentityClaimRequired {
            error: super::CLAIM_IN_TREATO_HEALTH.to_string(),
            code: "identity_claim_required".to_string(),
            first_name: "Lakshmi".to_string(),
            claim_token: "tkt-0123456789abcdef".to_string(),
            expires_in: super::CLAIM_TICKET_TTL_SECS,
        };
        let printed = format!("{asked:?}");
        assert!(!printed.contains("Lakshmi"), "{printed}");
        assert!(!printed.contains("tkt-0123456789abcdef"), "{printed}");
        assert!(printed.contains("identity_claim_required"));
    }

    #[test]
    fn indian_numbers_must_be_real_mobiles() {
        assert!(super::is_valid_phone("+919876543210"));
        assert!(super::is_valid_phone("+916000000000"));
        assert!(!super::is_valid_phone("+913034153267"));
        assert!(!super::is_valid_phone("+91987654321"));
        assert!(super::is_valid_phone("+14155552671"));
    }
}

#[cfg(test)]
mod hook_tests {
    //! DB-backed: skipped (returns at once) without `TREATO_TEST_DATABASE_URL`.

    use axum::http::{HeaderMap, HeaderValue};
    use treato_common::webhook::HookEvent;
    use uuid::Uuid;

    use super::resolve_or_create_user;
    use crate::handlers::phone::hook_tests::{fired_by, subscribe};
    use crate::test_support::{test_database_url, test_state};

    #[tokio::test(flavor = "multi_thread")]
    async fn a_phone_otp_sign_up_queues_post_register_and_a_sign_in_does_not() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let hook = subscribe(&state, &[HookEvent::PostRegister]).await;
        // A client address of its own, so the per-IP account limit never trips.
        let mut headers = HeaderMap::new();
        let ip = format!("198.51.100.{}", Uuid::new_v4().as_u128() % 250 + 1);
        headers.insert(
            crate::client_ip::CLIENT_IP_HEADER,
            HeaderValue::from_str(&ip).unwrap(),
        );
        let phone = format!(
            "+91{}",
            6_000_000_000 + Uuid::new_v4().as_u128() % 3_999_999_999
        );

        let (user, is_new) = resolve_or_create_user(&state, &phone, &phone, &headers)
            .await
            .unwrap();
        assert!(is_new);
        let audit_ids = |state: &crate::AppState, user_id: Uuid| {
            let audit = state.storage.audit();
            async move {
                audit
                    .list_events(&treato_storage::audit::AuditEventFilter {
                        target_id: Some(user_id.to_string()),
                        key_prefix: Some("Interaction.Register".to_string()),
                        limit: 100,
                        ..Default::default()
                    })
                    .await
                    .unwrap()
                    .events
            }
        };
        let events = audit_ids(&state, user.id).await;
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].metadata,
            Some(serde_json::json!({ "channel": "sms" }))
        );
        assert!(!serde_json::to_string(&events[0]).unwrap().contains(&phone));
        let ids: Vec<Uuid> = events.iter().map(|e| e.id).collect();
        assert_eq!(fired_by(&state, hook, &ids).await, vec!["PostRegister"]);

        // The same phone again is a sign-in: no second registration.
        let (again, is_new) = resolve_or_create_user(&state, &phone, &phone, &headers)
            .await
            .unwrap();
        assert!(!is_new);
        assert_eq!(again.id, user.id);
        assert_eq!(audit_ids(&state, user.id).await.len(), 1);

        let _ = state.storage.webhooks().delete(hook).await;
        let _ = state.storage.users().delete(user.id).await;
    }
}
