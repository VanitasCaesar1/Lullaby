//! Email OTP handlers
//!
//! POST /email/otp/send   — Send OTP to email (must have account with that email)
//! POST /email/otp/verify  — Verify OTP and return tokens

use super::org_sign_in::{require_org_sign_in, SignInError, SignInMethod};
use axum::http::HeaderMap;
use axum::{extract::State, http::StatusCode, Json};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use treato_auth_core::email_otp::OTP_STORAGE_UNAVAILABLE;
use treato_auth_core::EmailOtpPurpose;
use treato_auth_core::JwtService;
use treato_common::{CredentialType, User};
use treato_storage::parse_user_agent;

use super::adaptive_mfa::SignInContext;
use super::mfa_policy::{passwordless_second_factor, SignInOutcome};
use super::register::ErrorResponse;
use crate::protection::{self, Ctx, Who};
use crate::AppState;

// ============================================================================
// POST /email/otp/send
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct EmailOtpSendRequest {
    /// Email address
    pub email: String,
    /// Turnstile token; required when the sign-in experience enables captcha.
    #[serde(default)]
    pub captcha_token: Option<String>,
    /// Registered native client id; lets first-party native apps skip the captcha.
    #[serde(default)]
    pub client_id: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct EmailOtpSendResponse {
    pub request_id: String,
    pub message: String,
}

/// Send OTP to an email address. The email must be linked to an existing account.
///
/// POST /email/otp/send
#[utoipa::path(
    post,
    path = "/email/otp/send",
    tag = "Sign in",
    operation_id = "email_otp_send",
    request_body = EmailOtpSendRequest,
    responses(
        (status = 200, description = "Success", body = EmailOtpSendResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 404, description = "Not found", body = crate::openapi::ApiErrorPlain),
        (status = 429, description = "Too many requests", body = crate::openapi::ApiErrorPlain),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain),
        (status = 503, description = "Unavailable", body = crate::openapi::ApiErrorPlain)
    )
)]
pub async fn email_otp_send(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<EmailOtpSendRequest>,
) -> Result<Json<EmailOtpSendResponse>, (StatusCode, Json<ErrorResponse>)> {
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
        super::sign_in_experience::Method::Code(super::sign_in_experience::Identifier::Email),
    )
    .await
    .map_err(super::sign_in_experience::plain_error)?;
    let email = req.email.trim().to_lowercase();

    if !is_valid_email(&email) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Invalid email address".to_string(),
            }),
        ));
    }

    // Many wrong codes for this address make the next send wait (S4); a send is never refused.
    protection::precheck_send(&state, Who::Identifier(&email)).await;

    if !state.email_otp_service.is_enabled() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse {
                error: "Email authentication is not configured".to_string(),
            }),
        ));
    }

    // Per-email rate limiting (3 OTPs per 5 minutes)
    {
        let email_key = format!("otp_email:{}", email);
        let (allowed, _) = state
            .storage
            .audit()
            .check_email_rate_limit(&email_key, 300, 3)
            .await
            .map_err(|e| {
                tracing::error!("Email rate limit check failed: {}", e);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "Internal error".to_string(),
                    }),
                )
            })?;

        if !allowed {
            super::phone::audit_message_rate_limited(&state, "email").await;
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                Json(ErrorResponse {
                    error: "Too many OTP requests. Please wait a few minutes.".to_string(),
                }),
            ));
        }
    }

    // Look up user by email: the verified credential, then legacy users.email. Another
    // account's unproven row is no account here, as at verify (`proven_identifier`).
    let user = match state
        .storage
        .credentials()
        .find_verified(CredentialType::Email, &email)
        .await
    {
        Ok(Some(cred)) => state.storage.users().get(cred.user_id).await.ok().flatten(),
        _ => None,
    };

    // Fallback: check legacy users.email column
    let user = match user {
        Some(u) => Some(u),
        None => state
            .storage
            .users()
            .get_by_email(&email)
            .await
            .ok()
            .flatten(),
    };

    // If no account has this email, tell the user
    let user = match user {
        Some(u) => u,
        None => {
            return Err((
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "No account is linked to this email address.".to_string(),
                }),
            ));
        }
    };

    // Send OTP
    protection::count_send(&state, protection::Send::Email).await;
    match state
        .email_otp_service
        .send_otp(&email, user.name.as_deref(), EmailOtpPurpose::SignIn)
        .await
    {
        Ok(request_id) => Ok(Json(EmailOtpSendResponse {
            request_id: request_id.to_string(),
            message: "Verification code sent to your email.".to_string(),
        })),
        Err(e) => {
            tracing::error!(user_id = %user.id, "Failed to send email OTP: {}", e);
            let (status, body) = map_send_error(&e);
            Err((status, Json(body)))
        }
    }
}

/// Map a `send_otp` error to an HTTP response. A pending-OTP storage outage is
/// a 503 `otp_unavailable` (retryable); anything else stays a generic 500.
pub(super) fn map_send_error(e: &str) -> (StatusCode, ErrorResponse) {
    if e == OTP_STORAGE_UNAVAILABLE {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorResponse {
                error: "otp_unavailable".to_string(),
            },
        )
    } else {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            ErrorResponse {
                error: "Failed to send verification code".to_string(),
            },
        )
    }
}

/// Map a `find_pending_by_email` / `verify_otp` error to an HTTP response. A
/// pending-OTP storage outage is a 503 `otp_unavailable` so clients retry
/// instead of telling the user the code was wrong; every other error stays 401
/// with the service's message.
pub(super) fn map_verify_error(e: String) -> (StatusCode, Json<ErrorResponse>) {
    if e == OTP_STORAGE_UNAVAILABLE {
        let (status, body) = map_send_error(&e);
        (status, Json(body))
    } else {
        (StatusCode::UNAUTHORIZED, Json(ErrorResponse { error: e }))
    }
}

// ============================================================================
// POST /email/otp/verify
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct EmailOtpVerifyRequest {
    /// Email address
    pub email: String,
    /// The OTP code
    pub code: String,
    /// OAuth client_id (for session tracking)
    #[serde(default)]
    pub client_id: Option<String>,
    /// App source (for per-app session limits)
    #[serde(default)]
    pub app_source: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct EmailOtpVerifyResponse {
    pub user_id: String,
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub is_new_user: bool,
    pub session_id: String,
}

/// Verify email OTP and return tokens.
///
/// POST /email/otp/verify
#[utoipa::path(
    post,
    path = "/email/otp/verify",
    tag = "Sign in",
    operation_id = "email_otp_verify",
    request_body = EmailOtpVerifyRequest,
    responses(
        (status = 200, description = "Success", body = SignInOutcome<EmailOtpVerifyResponse>),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 401, description = "Unauthorized", body = crate::openapi::ApiErrorPlain),
        (status = 404, description = "Not found", body = crate::openapi::ApiErrorPlain),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain),
        (status = 403, description = "Refused", body = crate::handlers::org_sign_in::OrgSignInRefusal),
        (status = 429, response = crate::openapi::EmptyRefusal)
    )
)]
pub async fn email_otp_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<EmailOtpVerifyRequest>,
) -> Result<Json<SignInOutcome<EmailOtpVerifyResponse>>, SignInError> {
    let email = req.email.trim().to_lowercase();

    if !is_valid_email(&email) {
        return Err(SignInError::from((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Invalid email address".to_string(),
            }),
        )));
    }

    // Find the pending OTP for this email
    let pending = state
        .email_otp_service
        .find_pending_by_email(&email, EmailOtpPurpose::SignIn)
        .await
        .map_err(|e| {
            tracing::error!("Email OTP lookup failed: {}", e);
            map_verify_error(e)
        })?;
    let request_id = match pending {
        Some(p) => p.request_id.to_string(),
        None => {
            return Err(SignInError::from((
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "No pending OTP for this email. Request a new code.".to_string(),
                }),
            )));
        }
    };

    // Verify the code
    let ctx = Ctx::new(&state, &headers, None);
    let verified = match state
        .email_otp_service
        .verify_otp(&request_id, &email, &req.code, EmailOtpPurpose::SignIn)
        .await
    {
        Ok(verified) => verified,
        Err(e) => {
            tracing::warn!("Email OTP verification failed: {}", e);
            if super::otp::is_wrong_code(&e) {
                protection::code_failed(&state, &ctx, Who::Identifier(&email)).await;
            }
            return Err(map_verify_error(e).into());
        }
    };

    if !verified {
        protection::code_failed(&state, &ctx, Who::Identifier(&email)).await;
        let client_ip = super::login::extract_ip(&headers);
        let user_agent = super::login::extract_ua(&headers);
        let attempt = treato_common::LoginAttempt::failure(
            &email,
            treato_common::LoginFailureReason::InvalidCredentials,
            &client_ip,
            &user_agent,
        )
        .with_login_method(treato_common::LoginMethod::EmailOtp);
        let _ = state.storage.audit().record_login(&attempt).await;

        return Err(SignInError::from((
            StatusCode::UNAUTHORIZED,
            Json(ErrorResponse {
                error: "Invalid verification code".to_string(),
            }),
        )));
    }

    // Settle who owns the address before looking it up: no unproven claim may answer.
    super::proven_identifier::settle_proven(
        &state,
        &headers,
        CredentialType::Email,
        &email,
        &email,
        // An email is never a placeholder's number: `ClaimRequired` cannot come back.
        super::proven_identifier::ClaimAnswer::Unasked,
    )
    .await
    .map_err(|e| {
        tracing::error!("settle proven email failed: {}", e);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "Internal error".to_string(),
            }),
        )
    })?;

    // Resolve user by email: after settling, only a verified credential answers.
    let user = match state
        .storage
        .credentials()
        .find_verified(CredentialType::Email, &email)
        .await
    {
        Ok(Some(cred)) => state
            .storage
            .users()
            .get(cred.user_id)
            .await
            .map_err(|e| {
                tracing::error!("DB error: {}", e);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "Internal error".to_string(),
                    }),
                )
            })?
            .ok_or_else(|| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "Internal error".to_string(),
                    }),
                )
            })?,
        _ => {
            // Fallback: legacy users.email. An unclaimed placeholder's address answers as an
            // unknown one (placeholder identities A4).
            state
                .storage
                .users()
                .get_by_email(&email)
                .await
                .map_err(|e| {
                    tracing::error!("DB error: {}", e);
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ErrorResponse {
                            error: "Internal error".to_string(),
                        }),
                    )
                })?
                .filter(|user| !user.is_unclaimed_placeholder())
                .ok_or_else(|| {
                    (
                        StatusCode::NOT_FOUND,
                        Json(ErrorResponse {
                            error: "No account linked to this email".to_string(),
                        }),
                    )
                })?
        }
    };

    complete_email_login(
        &state,
        &headers,
        user,
        &email,
        req.client_id.as_deref(),
        req.app_source.as_deref(),
        EmailProof::Code,
    )
    .await
    .map(Json)
}

/// How control of an email address was proved. It names the login method recorded in login
/// history and the channel recorded on the register event of a first login.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EmailProof {
    /// A one-time code sent to the address.
    Code,
    /// A single-use link sent to the address.
    Link,
}

impl EmailProof {
    fn register_channel(self) -> &'static str {
        match self {
            Self::Code => "email",
            Self::Link => "magic_link",
        }
    }

    fn login_method(self) -> treato_common::LoginMethod {
        match self {
            Self::Code => treato_common::LoginMethod::EmailOtp,
            Self::Link => treato_common::LoginMethod::MagicLink,
        }
    }
}

/// Finish an email login for a user whose control of `email` is already proved (an OTP code or
/// a magic link): record the login, apply first-login organization auto-join, and issue the
/// session and tokens. Shared by `email_otp_verify` and `magic_link_verify`.
///
/// `proof` selects the login method written to login history and the channel recorded on the
/// `PostRegister` audit event when this is the account's first login. The login goes through
/// `fire_login_events` exactly once.
pub(super) async fn complete_email_login(
    state: &AppState,
    headers: &HeaderMap,
    mut user: User,
    email: &str,
    client_id: Option<&str>,
    app_source: Option<&str>,
    proof: EmailProof,
) -> Result<SignInOutcome<EmailOtpVerifyResponse>, SignInError> {
    // A user's first login is where organization auto-join by email domain applies.
    let first_login = user.last_login.is_none();
    // The code just proved control of the account's own email address.
    let proved_account_email = user.email.eq_ignore_ascii_case(email);
    if proved_account_email {
        user.email_verified = true;
    }

    // Organization sign-in policy: a code or a link is refused for an SSO-only domain.
    let method = match proof {
        EmailProof::Link => SignInMethod::MagicLink,
        EmailProof::Code => SignInMethod::EmailOtp,
    };
    require_org_sign_in(state, &user, method).await?;

    // A second factor, when one is owed, comes before the sign-in is recorded.
    let first_factor = match proof {
        EmailProof::Code => treato_common::amr::method::EMAIL_OTP,
        EmailProof::Link => treato_common::amr::method::MAGIC_LINK,
    };
    let step = passwordless_second_factor(
        state,
        &user,
        &SignInContext::from_headers(headers, first_factor),
    )
    .await?;
    if let Some(challenge) = step.challenge {
        if proved_account_email {
            let _ = state.storage.users().update(&user).await;
        }
        return Ok(SignInOutcome::MfaRequired(Box::new(challenge)));
    }
    let adaptive = step.adaptive;

    // Update last login
    user.last_login = Some(Utc::now());
    user.failed_login_attempts = 0;
    user.locked_until = None;
    let _ = state.storage.users().update(&user).await;
    if first_login {
        super::phone::audit_registered(state, user.id, proof.register_channel()).await;
    }
    if first_login && proved_account_email {
        super::jit::apply_jit_membership(state, &user).await;
    }

    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let resolved_ip = super::login::extract_ip(headers);
    let ip = if resolved_ip.is_empty() {
        "unknown"
    } else {
        resolved_ip.as_str()
    };
    let dn = headers.get("x-device-name").and_then(|v| v.to_str().ok());
    let dos = headers.get("x-device-os").and_then(|v| v.to_str().ok());

    if super::login::uses_health_direct_session(client_id) {
        let (access_token, refresh_token, expires_in, session_id) =
            super::login::issue_health_direct_tokens(
                state,
                &user,
                ua,
                ip,
                dn,
                dos,
                Some(vec!["email".to_string()]),
            )
            .await?;
        super::login::fire_login_events_with(
            state,
            &user,
            super::login::LoginEvent::new(ip, ua, proof.login_method(), client_id, Some("health"))
                .flagged(adaptive),
        )
        .await;
        return Ok(SignInOutcome::Tokens(EmailOtpVerifyResponse {
            user_id: user.id.to_string(),
            access_token,
            refresh_token,
            token_type: "Bearer".to_string(),
            expires_in,
            is_new_user: false,
            session_id,
        }));
    }

    // Create tokens with RBAC claims
    let treato_claims = super::claims::build_treato_claims_for_session(
        state,
        &crate::handlers::claims::ClaimsRequest::new(
            user.id,
            &crate::sso_binding::SessionBinding::fresh_sign_in(),
        )
        .client(client_id),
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
            Some(true), // email verified via OTP
            treato_claims,
            client_id,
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

    let device = parse_user_agent(ua);
    let geo = state.geoip.lookup(ip);

    // Enforce per-app session limits
    let effective_source = super::login::effective_app_source(app_source, client_id).to_string();
    super::login::enforce_session_limit_for_app(state, user.id, &effective_source).await;

    let mut session = super::login::new_session(state, user.id, refresh_token_hash, client_id)
        .await
        .with_metadata(Some(ua.to_string()), Some(ip.to_string()))
        .with_app_source(
            Some(effective_source.clone()),
            client_id.map(str::to_string),
        )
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
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to create session".to_string(),
                }),
            )
        })?;

    tracing::info!(user_id = %user.id, session_id = %session.id, "User logged in via email");

    super::login::fire_login_events_with(
        state,
        &user,
        super::login::LoginEvent::new(ip, ua, proof.login_method(), client_id, app_source)
            .flagged(adaptive),
    )
    .await;

    Ok(SignInOutcome::Tokens(EmailOtpVerifyResponse {
        user_id: user.id.to_string(),
        access_token,
        refresh_token,
        token_type: "Bearer".to_string(),
        expires_in: state.config.jwt.access_token_ttl_secs,
        is_new_user: false,
        session_id: session.id.to_string(),
    }))
}

// ============================================================================
// Helpers
// ============================================================================

fn is_valid_email(email: &str) -> bool {
    let parts: Vec<&str> = email.split('@').collect();
    if parts.len() != 2 {
        return false;
    }
    let local = parts[0];
    let domain = parts[1];
    !local.is_empty() && domain.contains('.') && domain.len() >= 3
}

#[cfg(test)]
mod tests {
    use super::{map_send_error, map_verify_error, EmailOtpVerifyRequest};
    use crate::test_support::{app_for, request_json, test_state_with_cache};
    use crate::AppState;
    use axum::http::{Method, StatusCode};
    use treato_auth_core::email_otp::OTP_STORAGE_UNAVAILABLE;
    use treato_common::{CacheConfig, User};
    use treato_storage::CacheStore;

    /// State whose OTP cache is disconnected (an outage) and whose email
    /// provider is configured, so routes reach the OTP service.
    async fn outage_state() -> AppState {
        let cache = CacheStore::connect(&CacheConfig {
            enabled: false,
            ..CacheConfig::default()
        })
        .await;
        test_state_with_cache(cache, |c| c.email.api_key = "test-key".to_string()).await
    }

    #[test]
    fn verify_storage_outage_maps_to_503_and_other_errors_stay_401() {
        let (status, body) = map_verify_error(OTP_STORAGE_UNAVAILABLE.to_string());
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            serde_json::to_value(&body.0).unwrap(),
            serde_json::json!({"error": "otp_unavailable"})
        );

        // The substring is not what matters: only the exact constant is an outage.
        for other in [
            "Too many attempts. Request a new code.",
            "OTP has expired",
            "OTP storage unavailable (retry)",
        ] {
            let (status, body) = map_verify_error(other.to_string());
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{other}");
            assert_eq!(body.0.error, other);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn verify_route_is_503_otp_unavailable_when_storage_is_down() {
        let app = app_for(outage_state().await).await;
        let resp = request_json(
            &app,
            Method::POST,
            "/email/otp/verify",
            &serde_json::json!({"email": "outage@example.invalid", "code": "123456"}),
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

    /// Skipped (returns early) unless `TREATO_TEST_DATABASE_URL` is set: the
    /// send route rate-limits and looks the account up in Postgres first.
    #[tokio::test(flavor = "multi_thread")]
    async fn send_route_is_503_otp_unavailable_when_storage_is_down() {
        if crate::test_support::test_database_url().is_none() {
            return;
        }
        let state = outage_state().await;
        let user = User::new(
            format!("otp-outage-{}@example.invalid", uuid::Uuid::new_v4()),
            "not-a-real-hash".to_string(),
        );
        state
            .storage
            .users()
            .create(&user)
            .await
            .expect("create user");
        let app = app_for(state.clone()).await;

        let resp = request_json(
            &app,
            Method::POST,
            "/email/otp/send",
            &serde_json::json!({"email": user.email}),
        )
        .await;
        let _ = state.storage.users().delete(user.id).await;

        assert_eq!(
            resp.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            resp.text()
        );
        assert_eq!(resp.json(), serde_json::json!({"error": "otp_unavailable"}));
    }

    #[test]
    fn storage_outage_maps_to_503_otp_unavailable() {
        let (status, body) = map_send_error(OTP_STORAGE_UNAVAILABLE);
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            serde_json::to_value(&body).unwrap(),
            serde_json::json!({"error": "otp_unavailable"})
        );
    }

    #[test]
    fn other_send_errors_stay_500() {
        let (status, _) = map_send_error("Failed to send verification code");
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn email_otp_selects_health_sessions_without_changing_mobile() {
        let health: EmailOtpVerifyRequest = serde_json::from_value(serde_json::json!({
            "email": "patient@example.com",
            "code": "000000",
            "client_id": "treato-health",
            "app_source": "health"
        }))
        .unwrap();
        let mobile: EmailOtpVerifyRequest = serde_json::from_value(serde_json::json!({
            "email": "patient@example.com",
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
}
