//! Email-first signup — resumable, no orphan accounts (design doc §8).
//!
//! A `PendingRegistration` (Redis, 24h TTL) accumulates state across steps; the
//! real `User` is not created until `/complete`. The client keeps the
//! `signup_token` and can `/resume` to jump back to the current step after an
//! interruption. Abandoned signups leave only the TTL-bounded pending record.
//!
//!   POST /register/email/start    {email}                  → signup_token, sends OTP
//!   POST /register/email/verify   {signup_token, code}     → email_verified=true
//!   POST /register/email/password {signup_token, password} → stores password hash
//!   POST /register/email/complete {signup_token, name?}    → creates User + tokens
//!   POST /register/email/resume   {signup_token}           → current step (for UI restore)
//!
//! Collision: if the email already belongs to a real account, `start` and
//! `complete` return 409 so the client routes the user to sign-in instead.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use treato_auth_core::{JwtService, PasswordService};
use treato_common::{CredentialType, LoginMethod, Session, User};
use treato_storage::parse_user_agent;

use super::org_sign_in::{require_org_sign_in_for_email, SignInError, SignInMethod};
use super::register::ErrorResponse;
use crate::protection::{self, Ctx, Who};
use crate::AppState;

// ============================================================================
// PendingRegistration — transient signup state (Redis, 24h TTL)
// ============================================================================

const PENDING_REG_PREFIX: &str = "pending_reg:";
const PENDING_REG_TTL_SECS: u64 = 86_400; // 24h

/// The signup step the client should render next. Derived from which fields of
/// the `PendingRegistration` are populated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SignupStep {
    /// Email OTP not yet verified.
    VerifyEmail,
    /// Email verified; password not yet set.
    SetPassword,
    /// Password set; ready to create the account.
    Complete,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingRegistration {
    signup_token: String,
    email: String,
    email_verified: bool,
    password_hash: Option<String>,
    name: Option<String>,
    created_at: DateTime<Utc>,
}

impl PendingRegistration {
    fn step(&self) -> SignupStep {
        if !self.email_verified {
            SignupStep::VerifyEmail
        } else if self.password_hash.is_none() {
            SignupStep::SetPassword
        } else {
            SignupStep::Complete
        }
    }
}

fn pending_key(token: &str) -> String {
    format!("{PENDING_REG_PREFIX}{token}")
}

/// 256-bit random, URL-safe signup token.
fn generate_signup_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, bytes)
}

async fn load_pending(state: &AppState, token: &str) -> Option<PendingRegistration> {
    let json = state.cache.get(&pending_key(token)).await.ok().flatten()?;
    serde_json::from_str(&json).ok()
}

/// Save the pending record, preserving whatever TTL remains (or a fresh 24h on
/// first write). We recompute against `created_at` so a slow multi-step signup
/// can't outlive the absolute 24h window.
async fn save_pending(state: &AppState, pending: &PendingRegistration) -> Result<(), ()> {
    let elapsed = (Utc::now() - pending.created_at).num_seconds().max(0) as u64;
    let ttl = PENDING_REG_TTL_SECS.saturating_sub(elapsed).max(1);
    let json = serde_json::to_string(pending).map_err(|_| ())?;
    state
        .cache
        .set(&pending_key(&pending.signup_token), &json, ttl)
        .await
        .map(|_| ())
        .map_err(|_| ())
}

async fn delete_pending(state: &AppState, token: &str) {
    let _ = state.cache.delete(&pending_key(token)).await;
}

// ============================================================================
// POST /register/email/start
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct RegisterEmailStartRequest {
    pub email: String,
    /// Turnstile token; required when the sign-in experience enables captcha.
    #[serde(default)]
    pub captcha_token: Option<String>,
    /// Registered native client id; lets first-party native apps skip the captcha.
    #[serde(default)]
    pub client_id: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RegisterEmailStartResponse {
    pub signup_token: String,
    pub request_id: String,
    pub message: String,
}

/// Begin email-first signup: create the pending record and send a verification OTP.
///
/// # Errors
/// - `400` invalid email
/// - `409` email already registered (sign in instead)
/// - `429` rate limited
/// - `503` email not configured, or OTP storage unavailable (`otp_unavailable`)
#[utoipa::path(
    post,
    path = "/register/email/start",
    tag = "Sign up",
    operation_id = "register_email_start",
    request_body = RegisterEmailStartRequest,
    responses(
        (status = 200, description = "Success", body = RegisterEmailStartResponse),
        (status = 409, description = "Conflict", body = crate::openapi::ApiErrorPlain),
        (status = 429, description = "Too many requests", body = crate::openapi::ApiErrorPlain),
        (status = 503, description = "Unavailable", body = crate::openapi::ApiErrorPlain),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain)
    )
)]
pub async fn register_email_start(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<RegisterEmailStartRequest>,
) -> Result<Json<RegisterEmailStartResponse>, (StatusCode, Json<ErrorResponse>)> {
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
        super::sign_in_experience::Method::SignUp(super::sign_in_experience::Identifier::Email),
    )
    .await
    .map_err(super::sign_in_experience::plain_error)?;
    let email = req.email.trim().to_lowercase();
    if !is_valid_email(&email) {
        return Err(bad("Enter a valid email address"));
    }
    if !state.email_otp_service.is_enabled() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: "Email authentication is not configured".into(),
            }),
        ));
    }
    if email_account_exists(&state, &email).await {
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: "An account with this email already exists. Please sign in instead.".into(),
            }),
        ));
    }

    // Rate-limit per email (5 / 5 min).
    let key = format!("register_email:{}", email);
    let (allowed, _) = state
        .storage
        .audit()
        .check_email_rate_limit(&key, 300, 5)
        .await
        .map_err(|e| {
            tracing::error!("register-email rate-limit check failed: {}", e);
            internal("Internal error")
        })?;
    if !allowed {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(ErrorResponse {
                error: "Too many requests. Please wait a few minutes.".into(),
            }),
        ));
    }

    let request_id = state
        .email_otp_service
        .send_otp(&email, None, treato_auth_core::EmailOtpPurpose::SignUp)
        .await
        .map_err(|e| {
            tracing::error!("register-email OTP send failed: {}", e);
            let (status, body) = super::email_otp::map_send_error(&e);
            (status, Json(body))
        })?;

    let pending = PendingRegistration {
        signup_token: generate_signup_token(),
        email: email.clone(),
        email_verified: false,
        password_hash: None,
        name: None,
        created_at: Utc::now(),
    };
    if save_pending(&state, &pending).await.is_err() {
        return Err(internal("Failed to start signup"));
    }

    Ok(Json(RegisterEmailStartResponse {
        signup_token: pending.signup_token,
        request_id: request_id.to_string(),
        message: "Verification code sent to your email.".into(),
    }))
}

// ============================================================================
// POST /register/email/verify — verify the email OTP (step 2)
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct RegisterEmailVerifyRequest {
    pub signup_token: String,
    pub code: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct StepResponse {
    pub signup_token: String,
    pub email: String,
    pub step: SignupStep,
    pub email_verified: bool,
    /// Present only in `warn` breach mode on the password step: `["password_breached"]`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<&'static str>,
}

/// Verify the emailed OTP and advance the pending registration.
///
/// # Errors
/// - `400` expired/unknown signup token
/// - `401` invalid or expired code
/// - `503` OTP storage unavailable (`otp_unavailable`); retry
#[utoipa::path(
    post,
    path = "/register/email/verify",
    tag = "Sign up",
    operation_id = "register_email_verify",
    request_body = RegisterEmailVerifyRequest,
    responses(
        (status = 200, description = "Success", body = StepResponse),
        (status = 429, response = crate::openapi::EmptyRefusal),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 401, description = "Unauthorized", body = crate::openapi::ApiErrorPlain),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain)
    )
)]
pub async fn register_email_verify(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<RegisterEmailVerifyRequest>,
) -> Result<Json<StepResponse>, (StatusCode, Json<ErrorResponse>)> {
    let mut pending = load_pending(&state, &req.signup_token)
        .await
        .ok_or_else(expired_token)?;

    // Idempotent: if already verified, just report the current step.
    if !pending.email_verified {
        let ctx = Ctx::new(&state, &headers, None);
        verify_emailed_code(&state, &ctx, &pending.email, &req.code).await?;
        pending.email_verified = true;
        if save_pending(&state, &pending).await.is_err() {
            return Err(internal("Failed to save progress"));
        }
    }

    Ok(Json(StepResponse {
        signup_token: pending.signup_token.clone(),
        email: pending.email.clone(),
        step: pending.step(),
        email_verified: pending.email_verified,
        warnings: Vec::new(),
    }))
}

/// Check `code` against the pending email OTP. A storage outage is `503
/// otp_unavailable`; every other failure is the same `401` as before.
async fn verify_emailed_code(
    state: &AppState,
    ctx: &Ctx,
    email: &str,
    code: &str,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    let otp = state
        .email_otp_service
        .find_pending_by_email(email, treato_auth_core::EmailOtpPurpose::SignUp)
        .await
        .map_err(super::email_otp::map_verify_error)?
        .ok_or((
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "No pending code for this email. Request a new one.".into(),
            }),
        ))?;
    let verified = match state
        .email_otp_service
        .verify_otp(
            &otp.request_id.to_string(),
            email,
            code,
            treato_auth_core::EmailOtpPurpose::SignUp,
        )
        .await
    {
        Ok(verified) => verified,
        Err(e) => {
            if super::otp::is_wrong_code(&e) {
                protection::code_failed(state, ctx, Who::Identifier(email)).await;
            }
            return Err(super::email_otp::map_verify_error(e));
        }
    };
    if !verified {
        protection::code_failed(state, ctx, Who::Identifier(email)).await;
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Invalid verification code".into(),
            }),
        ));
    }
    Ok(())
}

// ============================================================================
// POST /register/email/password — set the password (step 3)
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct RegisterEmailPasswordRequest {
    pub signup_token: String,
    pub password: String,
}

/// Store the password hash on the pending registration.
///
/// # Errors
/// - `400` expired token / email not yet verified / weak password
#[utoipa::path(
    post,
    path = "/register/email/password",
    tag = "Sign up",
    operation_id = "register_email_password",
    request_body = RegisterEmailPasswordRequest,
    responses(
        (status = 200, description = "Success", body = StepResponse),
        (status = 429, response = crate::openapi::EmptyRefusal),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain)
    )
)]
pub async fn register_email_password(
    State(state): State<AppState>,
    Json(req): Json<RegisterEmailPasswordRequest>,
) -> Result<Json<StepResponse>, (StatusCode, Json<ErrorResponse>)> {
    let mut pending = load_pending(&state, &req.signup_token)
        .await
        .ok_or_else(expired_token)?;

    if !pending.email_verified {
        return Err(bad("Verify your email before setting a password"));
    }
    let policy = super::sign_in_experience::password_policy(&state).await;
    if let Err(violations) = policy.validate(&req.password) {
        return Err(bad(&violations.join("; ")));
    }
    let breach_warning = super::check_breach(&state, &req.password)
        .await
        .map_err(|e| bad(&e.into_message()))?;

    let password_hash = PasswordService::hash_async(req.password.clone())
        .await
        .map_err(|e| {
            tracing::error!("Failed to hash password: {}", e);
            internal("Failed to process signup")
        })?;
    pending.password_hash = Some(password_hash);
    if save_pending(&state, &pending).await.is_err() {
        return Err(internal("Failed to save progress"));
    }

    Ok(Json(StepResponse {
        signup_token: pending.signup_token.clone(),
        email: pending.email.clone(),
        step: pending.step(),
        email_verified: pending.email_verified,
        warnings: super::warnings(breach_warning),
    }))
}

// ============================================================================
// POST /register/email/complete — create the account (step 4)
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct RegisterEmailCompleteRequest {
    pub signup_token: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub app_source: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RegisterEmailCompleteResponse {
    pub user_id: String,
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub is_new_user: bool,
    pub session_id: String,
}

/// Create the real account from a fully-populated pending registration and
/// issue tokens. Consumes (deletes) the pending record on success.
///
/// # Errors
/// - `400` expired token / signup not finished (email unverified or no password)
/// - `409` email became a real account meanwhile (sign in)
#[utoipa::path(
    post,
    path = "/register/email/complete",
    tag = "Sign up",
    operation_id = "register_email_complete",
    request_body = RegisterEmailCompleteRequest,
    responses(
        (status = 200, description = "Success", body = RegisterEmailCompleteResponse),
        (status = 403, description = "Refused", body = crate::handlers::org_sign_in::OrgSignInRefusal),
        (status = 429, response = crate::openapi::EmptyRefusal),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 401, description = "Unauthorized", body = crate::openapi::ApiErrorPlain),
        (status = 409, description = "Conflict", body = crate::openapi::ApiErrorPlain),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain),
        (status = 503, description = "Unavailable", body = crate::openapi::ApiErrorPlain)
    )
)]
pub async fn register_email_complete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RegisterEmailCompleteRequest>,
) -> Result<Json<RegisterEmailCompleteResponse>, SignInError> {
    let pending = load_pending(&state, &req.signup_token)
        .await
        .ok_or_else(expired_token)?;
    // A new password account on a domain whose organization requires SSO is refused.
    require_org_sign_in_for_email(&state, &pending.email, SignInMethod::Password).await?;
    Ok(complete_registration(state, headers, req, pending).await?)
}

async fn complete_registration(
    state: AppState,
    headers: HeaderMap,
    req: RegisterEmailCompleteRequest,
    pending: PendingRegistration,
) -> Result<Json<RegisterEmailCompleteResponse>, (StatusCode, Json<ErrorResponse>)> {
    if !pending.email_verified {
        return Err(bad("Verify your email first"));
    }
    let password_hash = match pending.password_hash.clone() {
        Some(h) => h,
        None => return Err(bad("Set a password first")),
    };
    let email = pending.email.clone();

    if email_account_exists(&state, &email).await {
        delete_pending(&state, &req.signup_token).await;
        return Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: "An account with this email already exists. Please sign in.".into(),
            }),
        ));
    }

    // Name precedence: value captured earlier in pending, else this request.
    let name = pending
        .name
        .clone()
        .or_else(|| req.name.as_ref().map(|n| n.trim().to_string()))
        .filter(|n| !n.is_empty());

    let mut user = User::new(email.clone(), password_hash);
    user.email_verified = true;
    user.name = name;
    user.last_login = Some(Utc::now());

    match state.storage.users().create(&user).await {
        Ok(()) => {}
        Err(treato_common::Error::UserAlreadyExists) => {
            delete_pending(&state, &req.signup_token).await;
            return Err((
                StatusCode::CONFLICT,
                Json(ErrorResponse {
                    error: "An account with this email already exists. Please sign in.".into(),
                }),
            ));
        }
        Err(e) => {
            tracing::error!("Failed to create user: {}", e);
            return Err(internal("Failed to create account"));
        }
    }

    // Consume the pending registration — signup is done.
    delete_pending(&state, &req.signup_token).await;

    let audit = treato_common::AuditLog::new(user.id, treato_common::AuditAction::AccountCreated)
        .with_details("Registered via email-first signup");
    let _ = state.storage.audit().record_audit(&audit).await;
    super::phone::audit_registered(&state, user.id, "email").await;

    // The email is verified: join the organization that owns its domain, if any, before the
    // tokens are issued so they list the membership.
    super::jit::apply_jit_membership(&state, &user).await;

    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let ip = super::login::extract_ip(&headers);
    let dn = headers.get("x-device-name").and_then(|v| v.to_str().ok());
    let dos = headers.get("x-device-os").and_then(|v| v.to_str().ok());

    if super::login::uses_health_direct_session(req.client_id.as_deref()) {
        let (access_token, refresh_token, expires_in, session_id) =
            super::login::issue_health_direct_tokens(
                &state,
                &user,
                ua,
                &ip,
                dn,
                dos,
                Some(vec!["email".to_string()]),
            )
            .await?;
        super::login::fire_login_events(
            &state,
            &user,
            &ip,
            ua,
            LoginMethod::EmailOtp,
            req.client_id.as_deref(),
            Some("health"),
        )
        .await;
        return Ok(Json(RegisterEmailCompleteResponse {
            user_id: user.id.to_string(),
            access_token,
            refresh_token,
            token_type: "Bearer".to_string(),
            expires_in,
            is_new_user: true,
            session_id,
        }));
    }

    // Issue Treato tokens (mirrors the email-OTP verify path).
    let treato_claims = super::claims::build_treato_claims_for_session(
        &state,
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
            user.phone.as_deref(),
            Some(true),
            treato_claims,
            req.client_id.as_deref(),
            session_id,
        )
        .map_err(|e| {
            tracing::error!("Failed to create access token: {}", e);
            internal("Failed to create session")
        })?;

    let refresh_token = state.jwt_service.create_refresh_token();
    let refresh_token_hash = JwtService::hash_refresh_token(&refresh_token);

    let device = parse_user_agent(ua);
    let geo = state.geoip.lookup(&ip);

    let app_source =
        super::login::effective_app_source(req.app_source.as_deref(), req.client_id.as_deref())
            .to_string();
    super::login::enforce_session_limit_for_app(&state, user.id, &app_source).await;

    let mut session = Session::new(
        user.id,
        refresh_token_hash,
        super::login::session_expiry_for_client(req.client_id.as_deref()),
    )
    .with_metadata(Some(ua.to_string()), Some(ip.clone()))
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
    );
    session.id = session_id;

    state
        .storage
        .sessions()
        .create(&session)
        .await
        .map_err(|e| {
            tracing::error!("Failed to create session: {}", e);
            internal("Failed to create session")
        })?;

    super::login::fire_login_events(
        &state,
        &user,
        &ip,
        ua,
        LoginMethod::EmailOtp,
        req.client_id.as_deref(),
        req.app_source.as_deref(),
    )
    .await;

    tracing::info!(user_id = %user.id, "New user registered via email-first signup");

    Ok(Json(RegisterEmailCompleteResponse {
        user_id: user.id.to_string(),
        access_token,
        refresh_token,
        token_type: "Bearer".to_string(),
        expires_in: state.config.jwt.access_token_ttl_secs,
        is_new_user: true,
        session_id: session.id.to_string(),
    }))
}

// ============================================================================
// POST /register/email/resume — restore UI to the current step
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct RegisterEmailResumeRequest {
    pub signup_token: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ResumeResponse {
    /// "in_progress" or "expired".
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signup_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step: Option<SignupStep>,
}

/// Return the current signup step for a `signup_token` so the client can jump
/// back to the right screen. Expired/unknown tokens report `status: "expired"`
/// (200) so the client cleanly restarts rather than erroring.
#[utoipa::path(
    post,
    path = "/register/email/resume",
    tag = "Sign up",
    operation_id = "register_email_resume",
    request_body = RegisterEmailResumeRequest,
    responses(
        (status = 200, description = "Success", body = ResumeResponse),
        (status = 429, response = crate::openapi::EmptyRefusal)
    )
)]
pub async fn register_email_resume(
    State(state): State<AppState>,
    Json(req): Json<RegisterEmailResumeRequest>,
) -> Json<ResumeResponse> {
    match load_pending(&state, &req.signup_token).await {
        Some(pending) => Json(ResumeResponse {
            status: "in_progress",
            signup_token: Some(pending.signup_token.clone()),
            email: Some(pending.email.clone()),
            step: Some(pending.step()),
        }),
        None => Json(ResumeResponse {
            status: "expired",
            signup_token: None,
            email: None,
            step: None,
        }),
    }
}

// ============================================================================
// Helpers
// ============================================================================

async fn email_account_exists(state: &AppState, email: &str) -> bool {
    // Only a verified credential counts: an unordered lookup could return another account's
    // unproven row and hide the owner's verified one (`proven_identifier`).
    if let Ok(Some(_)) = state
        .storage
        .credentials()
        .find_verified(CredentialType::Email, email)
        .await
    {
        return true;
    }
    state
        .storage
        .users()
        .get_by_email(email)
        .await
        .ok()
        .flatten()
        .is_some()
}

fn is_valid_email(email: &str) -> bool {
    let parts: Vec<&str> = email.split('@').collect();
    parts.len() == 2
        && !parts[0].is_empty()
        && parts[1].contains('.')
        && !parts[1].starts_with('.')
        && !parts[1].ends_with('.')
}

fn expired_token() -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::BAD_REQUEST,
        Json(ErrorResponse {
            error: "Your signup session expired. Please start again.".into(),
        }),
    )
}

fn bad(msg: &str) -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::BAD_REQUEST,
        Json(ErrorResponse {
            error: msg.to_string(),
        }),
    )
}

fn internal(msg: &str) -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(ErrorResponse {
            error: msg.to_string(),
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::{verify_emailed_code, RegisterEmailCompleteRequest};
    use crate::test_support::{app_for, request_json, test_state_with_cache};
    use crate::AppState;
    use axum::http::{Method, StatusCode};
    use treato_common::CacheConfig;
    use treato_storage::CacheStore;

    /// Disconnected OTP cache (an outage) with the email provider configured.
    async fn outage_state() -> AppState {
        let cache = CacheStore::connect(&CacheConfig {
            enabled: false,
            ..CacheConfig::default()
        })
        .await;
        test_state_with_cache(cache, |c| c.email.api_key = "test-key".to_string()).await
    }

    /// The verify route needs a pending signup in the same cache that is down,
    /// so the route cannot reach this step in-process; this drives the
    /// step `register_email_verify` delegates to.
    #[tokio::test(flavor = "multi_thread")]
    async fn verify_step_is_503_otp_unavailable_when_storage_is_down() {
        let state = outage_state().await;
        let (status, body) = verify_emailed_code(
            &state,
            &crate::protection::Ctx::new(&state, &axum::http::HeaderMap::new(), None),
            "outage@example.invalid",
            "123456",
        )
        .await
        .expect_err("storage outage must fail");
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            serde_json::to_value(&body.0).unwrap(),
            serde_json::json!({"error": "otp_unavailable"})
        );
    }

    /// Skipped (returns early) unless `TREATO_TEST_DATABASE_URL` is set: the
    /// start route checks the account and rate limit in Postgres first.
    #[tokio::test(flavor = "multi_thread")]
    async fn start_route_is_503_otp_unavailable_when_storage_is_down() {
        if crate::test_support::test_database_url().is_none() {
            return;
        }
        // The sign-up gate reads the global sign-in experience row, which other tests rewrite.
        let _row = crate::handlers::sign_in_experience::tests::ROW_LOCK
            .lock()
            .await;
        let app = app_for(outage_state().await).await;
        let resp = request_json(
            &app,
            Method::POST,
            "/register/email/start",
            &serde_json::json!({
                "email": format!("signup-outage-{}@example.invalid", uuid::Uuid::new_v4())
            }),
        )
        .await;
        assert_eq!(
            resp.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            resp.text()
        );
        assert_eq!(resp.json(), serde_json::json!({"error": "otp_unavailable"}));
    }

    #[test]
    fn email_registration_selects_health_sessions_without_changing_mobile() {
        let health: RegisterEmailCompleteRequest = serde_json::from_value(serde_json::json!({
            "signup_token": "opaque-token",
            "client_id": "treato-health",
            "app_source": "health"
        }))
        .unwrap();
        let mobile: RegisterEmailCompleteRequest = serde_json::from_value(serde_json::json!({
            "signup_token": "opaque-token",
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
}
