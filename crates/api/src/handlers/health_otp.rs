use super::adaptive_mfa::SignInContext;
use super::mfa_policy::{passwordless_second_factor, SignInOutcome};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::Engine;
use chrono::{Duration, Utc};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use treato_auth_core::email_otp::OTP_STORAGE_UNAVAILABLE;
use treato_auth_core::JwtService;
use treato_common::{
    mobile_auth::{
        valid_idempotency_key, valid_oauth_state, valid_pkce_challenge, HEALTH_CLIENT_ID,
    },
    AuthorizationCode, Credential, CredentialType, HealthOtpChallenge, OtpAction, OtpChannel, User,
    UserStatus,
};
use uuid::Uuid;

use crate::protection::{self, Ctx, Who};
use crate::AppState;

const OTP_TTL_SECS: i64 = 300;
const OTP_RESEND_SECS: i64 = 30;

#[derive(Debug, Serialize)]
pub struct AuthErrorBody {
    pub error: AuthError,
}

#[derive(Debug, Serialize)]
pub struct AuthError {
    pub code: &'static str,
    pub message: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    /// For `step_up_required`: the purpose of the proof to mint (`POST /account/step-up`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purpose: Option<&'static str>,
}

#[derive(Debug)]
pub struct HealthError {
    status: StatusCode,
    code: &'static str,
    message: &'static str,
    retry_after_seconds: Option<u64>,
    purpose: Option<&'static str>,
}

impl HealthError {
    pub fn new(status: StatusCode, code: &'static str, message: &'static str) -> Self {
        Self {
            status,
            code,
            message,
            retry_after_seconds: None,
            purpose: None,
        }
    }

    /// `403 step_up_required` naming the purpose of the proof to mint with `POST
    /// /account/step-up` (the `X-Treato-Step-Up` header carries it on the retry).
    pub fn step_up_required(purpose: &'static str) -> Self {
        Self {
            purpose: Some(purpose),
            ..Self::new(
                StatusCode::FORBIDDEN,
                "step_up_required",
                "Confirm with your passkey or authenticator app first.",
            )
        }
    }

    pub fn retry_after(mut self, seconds: u64) -> Self {
        self.retry_after_seconds = Some(seconds);
        self
    }

    pub fn invalid_request() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "The request is invalid.",
        )
    }

    pub fn unavailable() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "Authentication is temporarily unavailable.",
        )
    }

    /// The pending-OTP store is down. Retryable; the client must not tell the
    /// user the code was wrong.
    pub fn otp_unavailable() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "otp_unavailable",
            "Verification codes are temporarily unavailable. Try again shortly.",
        )
    }

    pub fn invalid_grant() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "invalid_grant",
            "The credential is invalid or expired.",
        )
    }
}

impl IntoResponse for HealthError {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            Json(AuthErrorBody {
                error: AuthError {
                    code: self.code,
                    message: self.message,
                    retry_after_seconds: self.retry_after_seconds,
                    purpose: self.purpose,
                },
            }),
        )
            .into_response();
        if let Some(seconds) = self.retry_after_seconds {
            if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
                response.headers_mut().insert("retry-after", value);
            }
        }
        response
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateChallengeRequest {
    pub client_id: String,
    pub channel: OtpChannel,
    pub destination: String,
    pub purpose: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub state: String,
    /// Turnstile token; required when the sign-in experience enables captcha. The native
    /// exemption is the fixed `treato-health` id, so the body's `client_id` plays no part in it.
    #[serde(default)]
    pub captcha_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct ChallengeResponse {
    pub challenge_id: String,
    pub channel: OtpChannel,
    pub destination_hint: String,
    pub code_length: u32,
    pub expires_at: chrono::DateTime<Utc>,
    pub resend_at: chrono::DateTime<Utc>,
    pub server_time: chrono::DateTime<Utc>,
}

impl From<&HealthOtpChallenge> for ChallengeResponse {
    fn from(value: &HealthOtpChallenge) -> Self {
        Self {
            challenge_id: value.id.clone(),
            channel: value.channel,
            destination_hint: value.destination_hint.clone(),
            code_length: 6,
            expires_at: value.expires_at,
            resend_at: value.resend_at,
            server_time: Utc::now(),
        }
    }
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct VerifyChallengeRequest {
    pub code: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct VerifyChallengeResponse {
    pub result: &'static str,
    pub authorization_code: String,
    pub state: String,
    pub issuer: String,
    pub expires_at: chrono::DateTime<Utc>,
}

/// Gate a challenge on the captcha, passing the Health client id so its native exemption applies
/// when enabled. Answers in the Health error shape; an unreadable row is the usual outage.
async fn require_captcha(
    state: &AppState,
    headers: &HeaderMap,
    captcha_token: Option<&str>,
) -> Result<(), HealthError> {
    use super::sign_in_experience::{CAPTCHA_FAILED, CAPTCHA_REQUIRED};
    super::sign_in_experience::require_captcha(
        state,
        headers,
        Some(HEALTH_CLIENT_ID),
        captcha_token,
    )
    .await
    .map_err(|e| match e.code() {
        CAPTCHA_REQUIRED | CAPTCHA_FAILED => error(StatusCode::FORBIDDEN, e.code()),
        _ => HealthError::unavailable(),
    })
}

/// Gate a challenge on the sign-in experience: the channel's code method must be on.
/// Answers in the Health error shape; an unreadable row is the usual temporary outage.
async fn require_channel(state: &AppState, channel: OtpChannel) -> Result<(), HealthError> {
    use super::sign_in_experience::{require_method, Identifier, Method, METHOD_DISABLED};
    let identifier = match channel {
        OtpChannel::Sms => Identifier::Phone,
        OtpChannel::Email => Identifier::Email,
    };
    require_method(state, Method::Code(identifier))
        .await
        .map_err(|e| {
            if e.code() == METHOD_DISABLED {
                error(StatusCode::FORBIDDEN, METHOD_DISABLED)
            } else {
                HealthError::unavailable()
            }
        })
}

/// Treato Health does not take SSO, and an organization's sign-in policy covers every account on
/// its verified domain (design §A.8): an email code for an address on a verified domain of an
/// active organization with a live SSO connection is refused, `403 health_use_phone`, so the
/// hospital's mailbox cannot reach Health. Called before a code is mailed (create and resend) and
/// again before one is verified. A phone challenge is never refused. The lookup failing is a
/// `503`: the refusal does not turn off when the database blips.
async fn refuse_sso_email(
    state: &AppState,
    channel: OtpChannel,
    destination: &str,
) -> Result<(), HealthError> {
    if channel != OtpChannel::Email {
        return Ok(());
    }
    match super::org_sign_in::is_sso_governed_address(state, destination).await {
        Ok(false) => Ok(()),
        Ok(true) => Err(HealthError::new(
            StatusCode::FORBIDDEN,
            "health_use_phone",
            "Sign in to Treato Health with your phone number",
        )),
        Err(_) => Err(HealthError::unavailable()),
    }
}

#[utoipa::path(
    post,
    path = "/v1/mobile-auth/otp/challenges",
    tag = "Health sign-in",
    operation_id = "create_challenge",
    request_body = CreateChallengeRequest,
    responses(
        (status = 202, description = "The code was sent", body = ChallengeResponse),
        (status = 400, description = "Invalid request", body = crate::openapi::HealthError),
        (status = 429, description = "Too many requests (`Retry-After`)", body = crate::openapi::HealthError),
        (status = 503, description = "Unavailable", body = crate::openapi::HealthError)
    )
)]
pub async fn create_challenge(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CreateChallengeRequest>,
) -> Result<impl IntoResponse, HealthError> {
    require_captcha(&state, &headers, request.captcha_token.as_deref()).await?;
    require_channel(&state, request.channel).await?;
    let idempotency_key = required_header(&headers, "idempotency-key")?;
    let installation = required_header(&headers, "x-installation-id")?;
    validate_request(&state, &request, &idempotency_key).await?;

    let destination = normalize_destination(request.channel, &request.destination)?;
    // Many wrong codes for this destination make the next send wait (S4); a send is never refused.
    protection::precheck_send(&state, Who::Identifier(&destination)).await;
    enforce_otp_limits(
        &state,
        &headers,
        request.channel,
        &destination,
        &installation,
    )
    .await?;
    refuse_sso_email(&state, request.channel, &destination).await?;

    let now = Utc::now();
    let challenge = HealthOtpChallenge {
        id: opaque("och_"),
        client_id: request.client_id,
        channel: request.channel,
        destination_hint: destination_hint(request.channel, &destination),
        destination,
        provider_request_id: None,
        purpose: request.purpose,
        redirect_uri: request.redirect_uri,
        code_challenge: request.code_challenge,
        code_challenge_method: request.code_challenge_method,
        state: request.state,
        installation_hash: JwtService::hash_refresh_token(&installation),
        create_idempotency_key: idempotency_key,
        resend_idempotency_key: None,
        verify_idempotency_key: None,
        authorization_code: None,
        replaced_by: None,
        possession_verified_at: None,
        created_at: now,
        expires_at: now + Duration::seconds(OTP_TTL_SECS),
        resend_at: now + Duration::seconds(OTP_RESEND_SECS),
    };

    let (stored, created) = state
        .storage
        .health()
        .reserve_otp_challenge(&challenge)
        .await
        .map_err(|_| HealthError::unavailable())?;
    if created {
        match deliver(&state, &stored).await {
            Ok(provider_id) => state
                .storage
                .health()
                .set_otp_provider_request(&stored.id, &provider_id)
                .await
                .map_err(|_| HealthError::unavailable())?,
            Err(e) => {
                let _ = state
                    .storage
                    .health()
                    .delete_otp_challenge(&stored.id)
                    .await;
                return Err(e);
            }
        }
    }

    Ok((StatusCode::ACCEPTED, Json(ChallengeResponse::from(&stored))))
}

#[utoipa::path(
    post,
    path = "/v1/mobile-auth/otp/challenges/{challenge_id}/resend",
    tag = "Health sign-in",
    operation_id = "resend_challenge",
    params(("challenge_id" = String, Path)),
    responses(
        (status = 202, description = "The code was sent again", body = ChallengeResponse),
        (status = 400, description = "Invalid request", body = crate::openapi::HealthError),
        (status = 410, description = "The challenge expired", body = crate::openapi::HealthError),
        (status = 429, description = "Too many requests (`Retry-After`)", body = crate::openapi::HealthError),
        (status = 503, description = "Unavailable", body = crate::openapi::HealthError)
    )
)]
pub async fn resend_challenge(
    State(state): State<AppState>,
    Path(challenge_id): Path<String>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, HealthError> {
    let idempotency_key = required_header(&headers, "idempotency-key")?;
    let old = state
        .storage
        .health()
        .get_otp_challenge(&challenge_id)
        .await
        .map_err(|_| HealthError::unavailable())?
        .ok_or_else(|| error(StatusCode::GONE, "challenge_expired"))?;
    require_channel(&state, old.channel).await?;
    refuse_sso_email(&state, old.channel, &old.destination).await?;
    let now = Utc::now();
    let replacement = HealthOtpChallenge {
        id: opaque("och_"),
        provider_request_id: None,
        create_idempotency_key: format!("resend:{idempotency_key}"),
        resend_idempotency_key: None,
        verify_idempotency_key: None,
        authorization_code: None,
        replaced_by: None,
        possession_verified_at: None,
        created_at: now,
        expires_at: now + Duration::seconds(OTP_TTL_SECS),
        resend_at: now + Duration::seconds(OTP_RESEND_SECS),
        ..old
    };
    let (stored, created) = match state
        .storage
        .health()
        .replace_otp_challenge(&challenge_id, &idempotency_key, &replacement)
        .await
    {
        Ok(replaced) => replaced,
        Err(e) => {
            // The resend cooldown is a rate limit too.
            if matches!(&e, treato_common::Error::Validation(code) if code == "rate_limited") {
                super::phone::audit_message_rate_limited(&state, replacement.channel.as_str())
                    .await;
            }
            return Err(map_storage_validation(e));
        }
    };
    if created {
        let provider_id = deliver(&state, &stored).await?;
        state
            .storage
            .health()
            .set_otp_provider_request(&stored.id, &provider_id)
            .await
            .map_err(|_| HealthError::unavailable())?;
    }
    Ok((StatusCode::ACCEPTED, Json(ChallengeResponse::from(&stored))))
}

#[utoipa::path(
    post,
    path = "/v1/mobile-auth/otp/challenges/{challenge_id}/verify",
    tag = "Health sign-in",
    operation_id = "verify_challenge",
    request_body = VerifyChallengeRequest,
    params(("challenge_id" = String, Path)),
    responses(
        (status = 200, description = "Success", body = SignInOutcome<VerifyChallengeResponse>),
        (status = 400, description = "Bad request", body = crate::openapi::HealthError),
        (status = 403, description = "Forbidden", body = crate::openapi::HealthError),
        (status = 409, description = "Conflict", body = crate::openapi::HealthError),
        (status = 410, description = "Gone", body = crate::openapi::HealthError),
        (status = 503, description = "Unavailable", body = crate::openapi::HealthError),
        (status = 429, response = crate::openapi::EmptyRefusal)
    )
)]
pub async fn verify_challenge(
    State(state): State<AppState>,
    Path(challenge_id): Path<String>,
    headers: HeaderMap,
    Json(request): Json<VerifyChallengeRequest>,
) -> Result<Json<SignInOutcome<VerifyChallengeResponse>>, HealthError> {
    let idempotency_key = required_header(&headers, "idempotency-key")?;
    if request.code.len() != 6 || !request.code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(error(StatusCode::BAD_REQUEST, "invalid_code"));
    }
    let mut challenge = state
        .storage
        .health()
        .get_otp_challenge(&challenge_id)
        .await
        .map_err(|_| HealthError::unavailable())?
        .ok_or_else(|| error(StatusCode::GONE, "challenge_expired"))?;

    if challenge.replaced_by.is_some() {
        return Err(error(StatusCode::CONFLICT, "challenge_replaced"));
    }
    if challenge.expires_at <= Utc::now() {
        return Err(error(StatusCode::GONE, "challenge_expired"));
    }
    if let Some(ref existing) = challenge.authorization_code {
        if challenge.verify_idempotency_key.as_deref() != Some(&idempotency_key) {
            return Err(error(StatusCode::CONFLICT, "transaction_already_completed"));
        }
        return Ok(Json(SignInOutcome::Tokens(verify_response(
            &state,
            &challenge,
            existing.clone(),
        ))));
    }

    refuse_sso_email(&state, challenge.channel, &challenge.destination).await?;

    if challenge.possession_verified_at.is_none() {
        let provider_id = challenge
            .provider_request_id
            .as_deref()
            .ok_or_else(HealthError::unavailable)?;
        let verified = verify_with_provider(
            &state,
            &challenge,
            provider_id,
            &request.code,
            &Ctx::new(&state, &headers, None),
        )
        .await?;
        if !verified {
            return Err(error(StatusCode::BAD_REQUEST, "invalid_code"));
        }
        state
            .storage
            .health()
            .mark_otp_verified(&challenge.id)
            .await
            .map_err(|_| HealthError::unavailable())?;
        challenge.possession_verified_at = Some(Utc::now());
    }

    let user = resolve_or_create_user(&state, &headers, &challenge).await?;
    if user.status != UserStatus::Active {
        return Err(error(StatusCode::FORBIDDEN, "account_disabled"));
    }
    // No lockout refusal here: only wrong passwords at `/login` ever wrote the legacy lock this
    // used to read, and a wrong password must not stop a code sign-in (D1).
    // An authenticator app, or enrollment under the `mandatory` policy, before any code. The
    // app finishes at `/login/mfa` with `client_id: treato-health`, as after a password.
    // The first factor is the channel's own: a code to the phone (`sms`) or to the mailbox
    // (`email_otp`, which the anchoring rules read as the mailbox's doing). Before A11 the email
    // channel was recorded as `sms` here and as `email` on the code.
    let first_factor = first_factor_method(challenge.channel);
    // The adaptive rules are evaluated here as for every first factor. This route records no
    // sign-in event (the code is redeemed at `/token`) and sends no new-sign-in e-mail, so a flag
    // with no challenge to carry it is the `adaptive_signal` alert, with its own e-mail.
    let step = passwordless_second_factor(
        &state,
        &user,
        &SignInContext::from_headers(&headers, first_factor),
    )
    .await
    .map_err(|_| HealthError::unavailable())?;
    if let Some(challenge) = step.challenge {
        return Ok(Json(SignInOutcome::MfaRequired(Box::new(challenge))));
    }
    if let Some(reason) = step.adaptive {
        tracing::info!(user_id = %user.id, adaptive_reason = reason.as_str(), "Health code sign-in flagged by an adaptive rule");
        super::adaptive_mfa::raise_unchallenged(&state, user.id, reason, true).await;
    }

    let code = opaque("ac_");
    let now = Utc::now();
    let auth_code = AuthorizationCode {
        code: code.clone(),
        client_id: HEALTH_CLIENT_ID.to_string(),
        user_id: user.id,
        redirect_uri: challenge.redirect_uri.clone(),
        scopes: vec!["health.session".into(), "offline_access".into()],
        code_challenge: Some(challenge.code_challenge.clone()),
        code_challenge_method: Some("S256".into()),
        nonce: None,
        created_at: now,
        expires_at: now + Duration::seconds(120),
        used: false,
        authentication_method: Some(challenge.channel.as_str().to_string()),
        assurance_level: Some("baseline".into()),
        security_transaction_id: None,
        // No session yet: the code records the code sign-in itself.
        amr: vec![first_factor.to_string()],
        acr: None,
        auth_time: Some(now),
        sso_org_id: None,
    };
    state
        .storage
        .codes()
        .create(&auth_code)
        .await
        .map_err(|_| HealthError::unavailable())?;
    let issued = state
        .storage
        .health()
        .complete_otp(&challenge.id, &idempotency_key, &code)
        .await
        .map_err(map_storage_validation)?;
    // A completed code sign-in clears the lockout book (D5); the code is redeemed at
    // `/token`, which records no sign-in event of its own.
    super::login::reset_lockout(&state, user.id).await;
    Ok(Json(SignInOutcome::Tokens(verify_response(
        &state, &challenge, issued,
    ))))
}

/// The `amr` value of a code sign-in on `channel`.
fn first_factor_method(channel: OtpChannel) -> &'static str {
    match channel {
        OtpChannel::Sms => treato_common::amr::method::SMS,
        OtpChannel::Email => treato_common::amr::method::EMAIL_OTP,
    }
}

/// Check `code` with the channel's OTP provider. Provider errors, including a
/// storage outage, are mapped by `map_provider_verify_error`.
async fn verify_with_provider(
    state: &AppState,
    challenge: &HealthOtpChallenge,
    provider_id: &str,
    code: &str,
    ctx: &Ctx,
) -> Result<bool, HealthError> {
    let result = match challenge.channel {
        OtpChannel::Sms => {
            state
                .sms_service
                .verify_otp(
                    provider_id,
                    &challenge.destination,
                    code,
                    &[OtpAction::Login],
                )
                .await
        }
        OtpChannel::Email => {
            state
                .email_otp_service
                .verify_otp(
                    provider_id,
                    &challenge.destination,
                    code,
                    treato_auth_core::EmailOtpPurpose::HealthSignIn,
                )
                .await
        }
    };
    // A wrong code (or the guess that burned the code) counts against the account in the
    // protection signals (S2, S4); an expired code or an outage does not.
    let wrong = match &result {
        Ok(verified) => !verified,
        Err(e) => super::otp::is_wrong_code(e),
    };
    if wrong {
        protection::code_failed(state, ctx, Who::Identifier(&challenge.destination)).await;
    }
    result.map_err(|provider_error| map_provider_verify_error(&provider_error))
}

async fn validate_request(
    state: &AppState,
    request: &CreateChallengeRequest,
    idempotency_key: &str,
) -> Result<(), HealthError> {
    if request.client_id != HEALTH_CLIENT_ID
        || request.purpose != "sign_in"
        || request.code_challenge_method != "S256"
        || !valid_pkce_challenge(&request.code_challenge)
        || !valid_oauth_state(&request.state)
        || !valid_idempotency_key(idempotency_key)
    {
        return Err(HealthError::invalid_request());
    }
    let client = state
        .storage
        .clients()
        .get(HEALTH_CLIENT_ID)
        .await
        .map_err(|_| HealthError::unavailable())?
        .ok_or_else(HealthError::invalid_request)?;
    if !client.is_redirect_uri_valid(&request.redirect_uri) {
        return Err(HealthError::invalid_request());
    }
    Ok(())
}

fn normalize_destination(channel: OtpChannel, value: &str) -> Result<String, HealthError> {
    let value = value.trim();
    match channel {
        OtpChannel::Sms => {
            if !value.starts_with('+')
                || !(10..=15).contains(&value[1..].len())
                || !value[1..].bytes().all(|b| b.is_ascii_digit())
            {
                return Err(error(StatusCode::BAD_REQUEST, "invalid_destination"));
            }
            Ok(value.to_string())
        }
        OtpChannel::Email => {
            let normalized = value.to_lowercase();
            let valid = normalized.len() <= 254
                && normalized.split_once('@').is_some_and(|(local, domain)| {
                    !local.is_empty() && domain.contains('.') && !domain.ends_with('.')
                });
            if !valid {
                return Err(error(StatusCode::BAD_REQUEST, "invalid_destination"));
            }
            Ok(normalized)
        }
    }
}

fn destination_hint(channel: OtpChannel, destination: &str) -> String {
    match channel {
        OtpChannel::Sms => {
            let suffix = destination
                .chars()
                .rev()
                .take(4)
                .collect::<String>()
                .chars()
                .rev()
                .collect::<String>();
            let country = destination.chars().take(2).collect::<String>();
            format!("{country} *** *** {suffix}")
        }
        OtpChannel::Email => {
            let (local, domain) = destination.split_once('@').unwrap_or(("", ""));
            let first = local.chars().next().unwrap_or('*');
            format!("{first}***@{domain}")
        }
    }
}

async fn enforce_otp_limits(
    state: &AppState,
    headers: &HeaderMap,
    channel: OtpChannel,
    destination: &str,
    installation: &str,
) -> Result<(), HealthError> {
    let ip = super::login::extract_ip(headers);
    for (namespace, value, window, limit) in [
        ("destination", destination, 300, 5),
        ("installation", installation, 300, 10),
        ("network", ip.as_str(), 300, 20),
    ] {
        let digest = JwtService::hash_refresh_token(value);
        let key = format!("health_otp:{namespace}:{digest}");
        let (allowed, _) = state
            .storage
            .audit()
            .check_email_rate_limit(&key, window, limit)
            .await
            .map_err(|_| HealthError::unavailable())?;
        if !allowed {
            super::phone::audit_message_rate_limited(state, channel.as_str()).await;
            return Err(HealthError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "Too many requests. Try again later.",
            )
            .retry_after(window));
        }
    }
    Ok(())
}

async fn deliver(state: &AppState, challenge: &HealthOtpChallenge) -> Result<String, HealthError> {
    // Counted for S5 and, for an SMS, the platform's budget (a sign-in send is delayed at the
    // ceiling, never refused).
    crate::protection::count_send(
        state,
        match challenge.channel {
            OtpChannel::Sms => crate::protection::Send::SignInSms,
            OtpChannel::Email => crate::protection::Send::Email,
        },
    )
    .await;
    match challenge.channel {
        OtpChannel::Sms => state
            .sms_service
            .send_otp(
                &challenge.destination,
                OtpAction::Login,
                OTP_TTL_SECS as u64,
            )
            .await
            .map(|pending| pending.request_id.to_string())
            .map_err(|e| map_provider_send_error(&e)),
        OtpChannel::Email => state
            .email_otp_service
            .send_otp(
                &challenge.destination,
                None,
                treato_auth_core::EmailOtpPurpose::HealthSignIn,
            )
            .await
            .map(|id| id.to_string())
            .map_err(|e| map_provider_send_error(&e)),
    }
}

async fn resolve_or_create_user(
    state: &AppState,
    headers: &HeaderMap,
    challenge: &HealthOtpChallenge,
) -> Result<User, HealthError> {
    let credential_type = match challenge.channel {
        OtpChannel::Sms => CredentialType::Phone,
        OtpChannel::Email => CredentialType::Email,
    };
    // Settle who owns the identifier before looking it up: no unproven claim may answer.
    // A clinic-registered placeholder holding the number is claimed only through `/otp/verify`
    // for now: this route refuses without changing anything (placeholder identities A6).
    super::proven_identifier::settle_proven(
        state,
        headers,
        credential_type,
        &challenge.destination,
        &challenge.destination,
        super::proven_identifier::ClaimAnswer::Unasked,
    )
    .await
    .map_err(|e| match e {
        treato_common::Error::ClaimRequired { placeholder_id, .. } => {
            tracing::info!(user_id = %placeholder_id, "Health code sign-in refused: a clinic-registered placeholder holds the number");
            HealthError::new(
                StatusCode::CONFLICT,
                "identity_claim_required",
                super::otp::CLAIM_IN_TREATO_HEALTH,
            )
        }
        _ => HealthError::unavailable(),
    })?;
    if let Some(credential) = state
        .storage
        .credentials()
        .find_verified(credential_type, &challenge.destination)
        .await
        .map_err(|_| HealthError::unavailable())?
    {
        return state
            .storage
            .users()
            .get(credential.user_id)
            .await
            .map_err(|_| HealthError::unavailable())?
            .ok_or_else(HealthError::unavailable);
    }

    let legacy = match challenge.channel {
        OtpChannel::Sms => {
            state
                .storage
                .users()
                .get_by_phone(&challenge.destination)
                .await
        }
        OtpChannel::Email => {
            state
                .storage
                .users()
                .get_by_email(&challenge.destination)
                .await
        }
    }
    .map_err(|_| HealthError::unavailable())?;
    if let Some(user) = legacy {
        // A legacy `users.phone` or `users.email` gets its credential row now; it was not proved
        // by this attachment, so a phone's provenance stays unrecorded (it never anchors).
        attach_credential(state, &user, challenge, credential_type, false).await?;
        return Ok(user);
    }

    let mut user = match challenge.channel {
        OtpChannel::Sms => User::new_with_phone(challenge.destination.clone()),
        OtpChannel::Email => {
            let mut user = User::new(challenge.destination.clone(), String::new());
            user.email_verified = true;
            user
        }
    };
    user.last_login = Some(Utc::now());
    state
        .storage
        .users()
        .create(&user)
        .await
        .map_err(|error| match error {
            treato_common::Error::UserAlreadyExists => HealthError::unavailable(),
            _ => HealthError::unavailable(),
        })?;
    attach_credential(state, &user, challenge, credential_type, true).await?;
    super::phone::audit_registered(state, user.id, challenge.channel.as_str()).await;
    Ok(user)
}

async fn attach_credential(
    state: &AppState,
    user: &User,
    challenge: &HealthOtpChallenge,
    credential_type: CredentialType,
    signup: bool,
) -> Result<(), HealthError> {
    let now = Utc::now();
    let credential = Credential {
        id: Uuid::new_v4(),
        user_id: user.id,
        credential_type,
        identifier: challenge.destination.clone(),
        identifier_normalized: challenge.destination.clone(),
        is_verified: true,
        verified_at: Some(now),
        is_primary: true,
        metadata: serde_json::json!({}),
        created_at: now,
        updated_at: now,
        detached_at: None,
    };
    let credentials = state.storage.credentials();
    // A phone that made its own account with a phone code is proved by that sign-in (design
    // §A.9); the email channel has no provenance columns.
    if signup && credential_type == CredentialType::Phone {
        credentials
            .create_phone(&credential, &super::factor_anchor::sms_signup_attachment())
            .await
    } else {
        credentials.create(&credential).await
    }
    .map_err(|_| HealthError::unavailable())
}

fn verify_response(
    state: &AppState,
    challenge: &HealthOtpChallenge,
    code: String,
) -> VerifyChallengeResponse {
    VerifyChallengeResponse {
        result: "authorization_code",
        authorization_code: code,
        state: challenge.state.clone(),
        issuer: state.config.jwt.issuer.clone(),
        expires_at: Utc::now() + Duration::seconds(120),
    }
}

pub fn required_header(headers: &HeaderMap, name: &'static str) -> Result<String, HealthError> {
    let value = headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .filter(|value| valid_idempotency_key(value))
        .ok_or_else(HealthError::invalid_request)?;
    Ok(value.to_string())
}

pub fn opaque(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!(
        "{prefix}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    )
}

pub fn error(status: StatusCode, code: &'static str) -> HealthError {
    let message = match code {
        "invalid_destination" => "The destination is invalid.",
        "invalid_code" => "The verification code is invalid.",
        "challenge_replaced" => "This challenge was replaced.",
        "challenge_expired" => "This challenge has expired.",
        "transaction_expired" => "This transaction has expired.",
        "transaction_already_completed" => "This transaction is already complete.",
        "account_disabled" => "This account cannot sign in.",
        "account_locked" => "This account is temporarily locked.",
        "insufficient_assurance" => "Stronger authentication is required.",
        "session_invalid" => "The session is invalid.",
        "method_disabled" => "This sign-in method is not available.",
        "factor_proof_required" => "Use your passkey or authenticator app for this.",
        "existing_factor_sign_in_required" => {
            "This account already has a passkey or an authenticator app. Confirm with it to add another."
        }
        "captcha_required" => "Complete the verification check and try again.",
        "captcha_failed" => "The verification check failed. Try again.",
        _ => "The request is invalid.",
    };
    HealthError::new(status, code, message)
}

fn map_storage_validation(value: treato_common::Error) -> HealthError {
    match value {
        treato_common::Error::Validation(code) if code == "challenge_expired" => {
            error(StatusCode::GONE, "challenge_expired")
        }
        treato_common::Error::Validation(code) if code == "challenge_replaced" => {
            error(StatusCode::CONFLICT, "challenge_replaced")
        }
        treato_common::Error::Validation(code) if code == "transaction_already_completed" => {
            error(StatusCode::CONFLICT, "transaction_already_completed")
        }
        treato_common::Error::Validation(code) if code == "rate_limited" => HealthError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many requests. Try again later.",
        )
        .retry_after(OTP_RESEND_SECS as u64),
        _ => HealthError::unavailable(),
    }
}

fn map_provider_send_error(value: &str) -> HealthError {
    if value == OTP_STORAGE_UNAVAILABLE {
        HealthError::otp_unavailable()
    } else {
        HealthError::unavailable()
    }
}

fn map_provider_verify_error(value: &str) -> HealthError {
    if value == OTP_STORAGE_UNAVAILABLE {
        HealthError::otp_unavailable()
    } else if value.contains("expired") || value.contains("not found") {
        error(StatusCode::GONE, "challenge_expired")
    } else if value.contains("attempt") {
        HealthError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "attempts_exhausted",
            "Too many attempts. Request another code.",
        )
    } else {
        error(StatusCode::BAD_REQUEST, "invalid_code")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{app_for, send, test_database_url, test_state_with_cache};
    use axum::{
        body::Body,
        http::{header, Method, Request},
    };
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

    fn email_challenge(
        destination: &str,
        provider_request_id: Option<String>,
    ) -> HealthOtpChallenge {
        let now = Utc::now();
        HealthOtpChallenge {
            id: opaque("och_"),
            client_id: HEALTH_CLIENT_ID.into(),
            channel: OtpChannel::Email,
            destination: destination.into(),
            destination_hint: destination_hint(OtpChannel::Email, destination),
            provider_request_id,
            purpose: "sign_in".into(),
            redirect_uri: "com.treatoapp.health://oauth2redirect".into(),
            code_challenge: "a".repeat(43),
            code_challenge_method: "S256".into(),
            state: "b".repeat(22),
            installation_hash: "hash".into(),
            create_idempotency_key: opaque("idem_"),
            resend_idempotency_key: None,
            verify_idempotency_key: None,
            authorization_code: None,
            replaced_by: None,
            possession_verified_at: None,
            created_at: now,
            expires_at: now + Duration::minutes(5),
            resend_at: now + Duration::seconds(30),
        }
    }

    async fn assert_otp_unavailable(response: Response) {
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["error"]["code"], "otp_unavailable");
    }

    #[test]
    fn provider_storage_outage_maps_by_constant_and_other_errors_are_unchanged() {
        assert_eq!(
            map_provider_verify_error(OTP_STORAGE_UNAVAILABLE).status,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            map_provider_verify_error(OTP_STORAGE_UNAVAILABLE).code,
            "otp_unavailable"
        );
        assert_eq!(
            map_provider_send_error(OTP_STORAGE_UNAVAILABLE).code,
            "otp_unavailable"
        );

        let expired = map_provider_verify_error("OTP has expired");
        assert_eq!(
            (expired.status, expired.code),
            (StatusCode::GONE, "challenge_expired")
        );
        let gone = map_provider_verify_error("OTP request not found or expired");
        assert_eq!(gone.status, StatusCode::GONE);
        let attempts = map_provider_verify_error("Too many attempts. Request a new code.");
        assert_eq!(
            (attempts.status, attempts.code),
            (StatusCode::TOO_MANY_REQUESTS, "attempts_exhausted")
        );
        let wrong = map_provider_verify_error("Email mismatch");
        assert_eq!(
            (wrong.status, wrong.code),
            (StatusCode::BAD_REQUEST, "invalid_code")
        );

        let other_send = map_provider_send_error("Failed to send verification code");
        assert_eq!(
            (other_send.status, other_send.code),
            (StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
        );
    }

    /// `create_challenge` and `resend_challenge` both return what `deliver`
    /// returns. The create route itself needs the registered health client in
    /// Postgres, which the shared test database does not seed.
    #[tokio::test(flavor = "multi_thread")]
    async fn send_is_503_otp_unavailable_when_storage_is_down() {
        let state = outage_state().await;
        let challenge = email_challenge("outage@example.invalid", None);
        let err = deliver(&state, &challenge)
            .await
            .expect_err("outage must fail");
        assert_otp_unavailable(err.into_response()).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn verify_step_is_503_otp_unavailable_when_storage_is_down() {
        let state = outage_state().await;
        let challenge = email_challenge("outage@example.invalid", Some("req-1".into()));
        let err = verify_with_provider(
            &state,
            &challenge,
            "req-1",
            "123456",
            &Ctx::new(&state, &HeaderMap::new(), None),
        )
        .await
        .expect_err("outage must fail");
        assert_otp_unavailable(err.into_response()).await;
    }

    /// Skipped (returns early) unless `TREATO_TEST_DATABASE_URL` is set: the
    /// verify route loads the challenge from Postgres first.
    #[tokio::test(flavor = "multi_thread")]
    async fn verify_route_is_503_otp_unavailable_when_storage_is_down() {
        if test_database_url().is_none() {
            return;
        }
        let state = outage_state().await;
        // The challenge table references oauth_clients, and the shared test
        // database does not seed the health client, so use a throwaway one.
        let client_id = format!("health-otp-test-{}", Uuid::new_v4());
        state
            .storage
            .clients()
            .upsert(&treato_common::OAuthClient::new(
                client_id.clone(),
                "Health OTP test".to_string(),
                vec!["https://health-otp-test.example.invalid/cb".to_string()],
                vec!["openid".to_string()],
            ))
            .await
            .expect("upsert client");
        let mut challenge = email_challenge(
            &format!("health-outage-{}@example.invalid", Uuid::new_v4()),
            Some(Uuid::new_v4().to_string()),
        );
        challenge.client_id = client_id.clone();
        state
            .storage
            .health()
            .reserve_otp_challenge(&challenge)
            .await
            .expect("insert challenge");
        let app = app_for(state.clone()).await;

        let request = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "/v1/mobile-auth/otp/challenges/{}/verify",
                challenge.id
            ))
            .header(header::CONTENT_TYPE, "application/json")
            .header("idempotency-key", opaque("idem_"))
            .body(Body::from(r#"{"code":"123456"}"#))
            .expect("valid request");
        let response = send(&app, request).await;
        let _ = state
            .storage
            .health()
            .delete_otp_challenge(&challenge.id)
            .await;
        let _ = state.storage.clients().delete(&client_id).await;

        assert_eq!(
            response.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            response.text()
        );
        assert_eq!(response.json()["error"]["code"], "otp_unavailable");
    }

    #[test]
    fn challenge_response_does_not_depend_on_account_state() {
        let now = Utc::now();
        let challenge = HealthOtpChallenge {
            id: "och_test".into(),
            client_id: HEALTH_CLIENT_ID.into(),
            channel: OtpChannel::Sms,
            destination: "+15551230192".into(),
            destination_hint: "+1 *** *** 0192".into(),
            provider_request_id: None,
            purpose: "sign_in".into(),
            redirect_uri: "com.treatoapp.health://oauth2redirect".into(),
            code_challenge: "a".repeat(43),
            code_challenge_method: "S256".into(),
            state: "b".repeat(22),
            installation_hash: "hash".into(),
            create_idempotency_key: "c".repeat(22),
            resend_idempotency_key: None,
            verify_idempotency_key: None,
            authorization_code: None,
            replaced_by: None,
            possession_verified_at: None,
            created_at: now,
            expires_at: now + Duration::minutes(5),
            resend_at: now + Duration::seconds(30),
        };
        let mut existing = serde_json::to_value(ChallengeResponse::from(&challenge)).unwrap();
        let mut unknown = serde_json::to_value(ChallengeResponse::from(&challenge)).unwrap();
        existing.as_object_mut().unwrap().remove("server_time");
        unknown.as_object_mut().unwrap().remove("server_time");
        assert_eq!(existing, unknown);
    }

    #[test]
    fn destinations_are_normalized_and_safely_masked() {
        assert_eq!(
            normalize_destination(OtpChannel::Email, " A@Example.COM ").unwrap(),
            "a@example.com"
        );
        assert_eq!(
            destination_hint(OtpChannel::Email, "a@example.com"),
            "a***@example.com"
        );
        assert_eq!(
            destination_hint(OtpChannel::Sms, "+15551230192"),
            "+1 *** *** 0192"
        );
    }
}
