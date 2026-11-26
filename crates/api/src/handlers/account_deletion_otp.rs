use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use treato_auth_core::{Channel, Claims, JwtService, PasswordService};
use treato_common::EmailTemplate;
use treato_common::OtpAction;
use treato_storage::{DeletionOtpChallenge, DeletionOtpDestination, OtpReservation};
use uuid::Uuid;

use crate::{
    handlers::health_otp::{error, opaque, required_header, HealthError},
    AppState,
};

const CHALLENGE_TTL_SECS: u64 = 300;
const PROOF_TTL_SECS: u64 = 300;

/// Emails that only exist because an account was imported with a phone.
const PLACEHOLDER_EMAIL_DOMAINS: [&str; 1] = ["@treato.local"];

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct DeletionOtpStartRequest {
    pub scope: String,
    pub action: String,
    /// Optional "sms" or "email". Without it, SMS is used when the account
    /// has a verified phone, otherwise email.
    #[serde(default)]
    pub channel: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DeletionOtpStartResponse {
    pub challenge_id: String,
    /// "sms" or "email"
    pub channel: &'static str,
    /// Masked phone or email the code went to.
    pub destination_hint: String,
    /// Kept for clients built before email codes; same as destination_hint.
    pub phone_hint: String,
    /// The other verified channel this account could use, if any.
    pub other_channel: Option<&'static str>,
    pub expires_in: u64,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct DeletionOtpVerifyRequest {
    pub code: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DeletionOtpVerifyResponse {
    pub proof_token: String,
    pub scope: String,
    pub action: String,
    pub expires_in: u64,
}

#[utoipa::path(
    post,
    path = "/v1/security/deletion-otp",
    tag = "Health security",
    operation_id = "start_deletion_otp",
    request_body = DeletionOtpStartRequest,
    responses(
        (status = 200, description = "Success", body = DeletionOtpStartResponse),
        (status = 201, description = "Success", body = DeletionOtpStartResponse),
        (status = 400, description = "Bad request", body = crate::openapi::HealthError),
        (status = 401, description = "Unauthorized", body = crate::openapi::HealthError),
        (status = 409, description = "Conflict", body = crate::openapi::HealthError),
        (status = 428, description = "Precondition required", body = crate::openapi::HealthError),
        (status = 429, description = "Too many requests", body = crate::openapi::HealthError),
        (status = 503, description = "Unavailable", body = crate::openapi::HealthError)
    ),
    security(("bearer" = []))
)]
pub async fn start_deletion_otp(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Json(request): Json<DeletionOtpStartRequest>,
) -> Result<(StatusCode, Json<DeletionOtpStartResponse>), HealthError> {
    reject_impersonation(&claims)?;
    let idempotency_key = required_header(&headers, "idempotency-key")?;
    let user_id = subject(&claims)?;
    let session_id = session_id(&claims)?;
    ensure_live_session(&state, user_id, session_id).await?;
    let (scope, action) = validate_scope_action(&request.scope, &request.action)?;
    client_scope_allowed(&claims, scope)?;
    let user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(|_| HealthError::unavailable())?
        .filter(|user| user.status == treato_common::UserStatus::Active)
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "account_disabled"))?;
    let (phone, email) = verified_contacts(&user);
    let wants_email = match request.channel.as_deref() {
        None => phone.is_none(),
        Some("sms") => false,
        Some("email") => true,
        Some(_) => return Err(HealthError::invalid_request()),
    };
    let (channel, other_channel) = match (wants_email, &phone, &email) {
        (false, Some(_), _) => ("sms", email.as_ref().map(|_| "email")),
        (true, _, Some(_)) => ("email", phone.as_ref().map(|_| "sms")),
        (_, None, None) => {
            return Err(error(
                StatusCode::PRECONDITION_REQUIRED,
                "verified_contact_required",
            ))
        }
        (false, None, Some(_)) => {
            return Err(error(
                StatusCode::PRECONDITION_REQUIRED,
                "verified_phone_required",
            ))
        }
        (true, Some(_), None) => {
            return Err(error(
                StatusCode::PRECONDITION_REQUIRED,
                "verified_email_required",
            ))
        }
    };
    let sending_email = channel == "email";
    if sending_email && !state.email_service.is_enabled()
        || !sending_email && !state.sms_service.is_enabled()
    {
        return Err(HealthError::unavailable());
    }

    let challenge_id = Uuid::new_v4();
    let expires_at = Utc::now() + Duration::seconds(CHALLENGE_TTL_SECS as i64);
    let email_code = sending_email.then(generate_code);
    let destination = match (&email_code, &phone, &email) {
        (Some(code), _, Some(email)) => DeletionOtpDestination::Email {
            email: email.clone(),
            code_hash: code_digest(challenge_id, code),
        },
        (None, Some(phone), _) => DeletionOtpDestination::Sms {
            phone_e164: phone.clone(),
        },
        _ => return Err(HealthError::unavailable()),
    };
    let destination_value = match &destination {
        DeletionOtpDestination::Sms { phone_e164 } => phone_e164.clone(),
        DeletionOtpDestination::Email { email, .. } => email.clone(),
    };
    let reservation = state
        .storage
        .account_deletion()
        .reserve_otp_challenge(
            challenge_id,
            user_id,
            session_id,
            scope,
            action,
            &destination,
            &digest(&destination_value),
            &digest(&idempotency_key),
            expires_at,
        )
        .await
        .map_err(|_| HealthError::unavailable())?;

    match reservation {
        OtpReservation::RateLimited => {
            return Err(HealthError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "Too many requests. Try again later.",
            )
            .retry_after(60))
        }
        OtpReservation::InProgress => return Err(HealthError::new(
            StatusCode::CONFLICT,
            "challenge_in_progress",
            "This OTP request is still being sent. Retry with the same idempotency key shortly.",
        )),
        OtpReservation::Conflict => {
            return Err(HealthError::new(
                StatusCode::CONFLICT,
                "idempotency_key_conflict",
                "This idempotency key belongs to a different request. Start with a new key.",
            ))
        }
        OtpReservation::RestartWithNewKey => {
            return Err(HealthError::new(
                StatusCode::CONFLICT,
                "new_idempotency_key_required",
                "This OTP request is no longer active. Start a new request with a new idempotency key.",
            ));
        }
        OtpReservation::Existing(existing) => {
            return Ok((
                StatusCode::OK,
                Json(start_response(&existing, other_channel)),
            ))
        }
        OtpReservation::Reserved(_) => {}
    }

    let delivered = match (&destination, email_code) {
        (DeletionOtpDestination::Sms { phone_e164 }, _) => state
            .sms_service
            .send_otp_with_channel(
                phone_e164,
                OtpAction::Verify,
                CHALLENGE_TTL_SECS,
                Some(Channel::Sms),
            )
            .await
            .map(|pending| pending.request_id.to_string())
            .ok(),
        (DeletionOtpDestination::Email { email, .. }, Some(code)) => state
            .email_service
            .send(
                email,
                user.name.as_deref(),
                EmailTemplate::AccountDeletionCode {
                    user_name: user.name.clone(),
                    code,
                    what: match scope {
                        "health" => "your Treato Health data".to_string(),
                        "family" => "a family profile you manage in Treato Health".to_string(),
                        _ => "your Treato account".to_string(),
                    },
                    cancelling: action == "cancel",
                    expires_in_minutes: (CHALLENGE_TTL_SECS / 60) as u32,
                },
            )
            .await
            // Email has no provider-side code; the challenge id marks delivery.
            .map(|_| format!("email:{challenge_id}"))
            .ok(),
        (DeletionOtpDestination::Email { .. }, None) => None,
    };
    let Some(provider_request_id) = delivered else {
        let _ = state
            .storage
            .account_deletion()
            .finish_otp_delivery(challenge_id, None)
            .await;
        return Err(HealthError::unavailable());
    };
    if !state
        .storage
        .account_deletion()
        .finish_otp_delivery(challenge_id, Some(&provider_request_id))
        .await
        .map_err(|_| HealthError::unavailable())?
    {
        return Err(HealthError::unavailable());
    }

    let hint = mask_destination(&destination_value);
    Ok((
        StatusCode::CREATED,
        Json(DeletionOtpStartResponse {
            challenge_id: challenge_id.to_string(),
            channel,
            destination_hint: hint.clone(),
            phone_hint: hint,
            other_channel,
            expires_in: CHALLENGE_TTL_SECS,
        }),
    ))
}

#[utoipa::path(
    post,
    path = "/v1/security/deletion-otp/{challenge_id}/verify",
    tag = "Health security",
    operation_id = "verify_deletion_otp",
    request_body = DeletionOtpVerifyRequest,
    params(("challenge_id" = String, Path)),
    responses(
        (status = 200, description = "Success", body = DeletionOtpVerifyResponse),
        (status = 400, description = "Bad request", body = crate::openapi::HealthError),
        (status = 401, description = "Unauthorized", body = crate::openapi::HealthError),
        (status = 503, description = "Unavailable", body = crate::openapi::HealthError)
    ),
    security(("bearer" = []))
)]
pub async fn verify_deletion_otp(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(challenge_id): Path<String>,
    Json(request): Json<DeletionOtpVerifyRequest>,
) -> Result<Json<DeletionOtpVerifyResponse>, HealthError> {
    reject_impersonation(&claims)?;
    let user_id = subject(&claims)?;
    let session_id = session_id(&claims)?;
    ensure_live_session(&state, user_id, session_id).await?;
    let challenge_id =
        Uuid::parse_str(&challenge_id).map_err(|_| HealthError::invalid_request())?;
    if !(4..=10).contains(&request.code.len())
        || !request.code.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(error(StatusCode::BAD_REQUEST, "invalid_code"));
    }
    let challenge = state
        .storage
        .account_deletion()
        .begin_otp_verification(challenge_id, user_id, session_id)
        .await
        .map_err(|_| HealthError::unavailable())?
        .ok_or_else(HealthError::invalid_grant)?;
    let verified = match challenge.channel.as_str() {
        "email" => {
            let stored = challenge
                .code_hash
                .as_deref()
                .ok_or_else(HealthError::invalid_grant)?;
            constant_time_eq(
                stored.as_bytes(),
                code_digest(challenge.id, &request.code).as_bytes(),
            )
        }
        _ => {
            let provider_request_id = challenge
                .provider_request_id
                .as_deref()
                .ok_or_else(HealthError::invalid_grant)?;
            let phone = challenge
                .phone_e164
                .as_deref()
                .ok_or_else(HealthError::invalid_grant)?;
            state
                .sms_service
                .verify_otp(
                    provider_request_id,
                    phone,
                    &request.code,
                    &[OtpAction::Verify],
                )
                .await
                .map_err(|_| HealthError::invalid_grant())?
        }
    };
    if !verified {
        return Err(error(StatusCode::UNAUTHORIZED, "invalid_code"));
    }

    let proof = opaque("dpr_");
    let proof_hash = digest(&proof);
    let stored = state
        .storage
        .account_deletion()
        .issue_proof(
            challenge.id,
            user_id,
            session_id,
            &proof_hash,
            Utc::now() + Duration::seconds(PROOF_TTL_SECS as i64),
        )
        .await
        .map_err(|_| HealthError::unavailable())?;
    if !stored {
        return Err(HealthError::invalid_grant());
    }
    Ok(Json(DeletionOtpVerifyResponse {
        proof_token: proof,
        scope: challenge.scope,
        action: challenge.action,
        expires_in: PROOF_TTL_SECS,
    }))
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DeletionMethodsResponse {
    /// The account has a password and can confirm by re-entering it.
    pub password: bool,
    /// Masked verified phone, if a code can go by SMS.
    pub sms_hint: Option<String>,
    /// Masked verified email, if a code can go by email.
    pub email_hint: Option<String>,
}

/// Which ways this account can confirm a deletion, so the client shows the
/// right first step without sending anything.
#[utoipa::path(
    get,
    path = "/v1/security/deletion-methods",
    tag = "Health security",
    operation_id = "deletion_methods",
    responses(
        (status = 200, description = "Success", body = DeletionMethodsResponse),
        (status = 401, response = crate::openapi::EmptyRefusal)
    ),
    security(("bearer" = []))
)]
pub async fn deletion_methods(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
) -> Result<Json<DeletionMethodsResponse>, HealthError> {
    reject_impersonation(&claims)?;
    let user_id = subject(&claims)?;
    let session_id = session_id(&claims)?;
    ensure_live_session(&state, user_id, session_id).await?;
    let user = active_user(&state, user_id).await?;
    let (phone, email) = verified_contacts(&user);
    Ok(Json(DeletionMethodsResponse {
        password: user.has_password(),
        sms_hint: phone
            .filter(|_| state.sms_service.is_enabled())
            .as_deref()
            .map(mask_phone),
        email_hint: email
            .filter(|_| state.email_service.is_enabled())
            .as_deref()
            .map(mask_destination),
    }))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct DeletionPasswordRequest {
    pub scope: String,
    pub action: String,
    pub password: String,
}

/// Confirms a deletion request or cancellation by re-entering the account
/// password. Returns the same single-use, session-bound proof as a code.
#[utoipa::path(
    post,
    path = "/v1/security/deletion-password",
    tag = "Health security",
    operation_id = "verify_deletion_password",
    request_body = DeletionPasswordRequest,
    responses(
        (status = 200, description = "Success", body = DeletionOtpVerifyResponse),
        (status = 401, description = "Unauthorized", body = crate::openapi::HealthError),
        (status = 428, description = "Precondition required", body = crate::openapi::HealthError),
        (status = 429, description = "Too many requests", body = crate::openapi::HealthError),
        (status = 503, description = "Unavailable", body = crate::openapi::HealthError)
    ),
    security(("bearer" = []))
)]
pub async fn verify_deletion_password(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Json(request): Json<DeletionPasswordRequest>,
) -> Result<Json<DeletionOtpVerifyResponse>, HealthError> {
    reject_impersonation(&claims)?;
    let user_id = subject(&claims)?;
    let session_id = session_id(&claims)?;
    ensure_live_session(&state, user_id, session_id).await?;
    let (scope, action) = validate_scope_action(&request.scope, &request.action)?;
    client_scope_allowed(&claims, scope)?;
    let user = active_user(&state, user_id).await?;
    if !user.has_password() {
        return Err(error(StatusCode::PRECONDITION_REQUIRED, "password_not_set"));
    }
    if request.password.is_empty() || request.password.len() > 1024 {
        return Err(error(StatusCode::UNAUTHORIZED, "invalid_password"));
    }
    let attempt_id = Uuid::new_v4();
    let expires_at = Utc::now() + Duration::seconds(CHALLENGE_TTL_SECS as i64);
    let recorded = state
        .storage
        .account_deletion()
        .record_password_attempt(
            attempt_id,
            user_id,
            session_id,
            scope,
            action,
            &digest(&format!("password:{user_id}")),
            expires_at,
        )
        .await
        .map_err(|_| HealthError::unavailable())?;
    if recorded.is_none() {
        return Err(HealthError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many tries. Wait 15 minutes, or confirm with a code instead.",
        )
        .retry_after(900));
    }
    let matches = PasswordService::verify_async(request.password, user.password_hash.clone())
        .await
        .map_err(|_| HealthError::unavailable())?;
    if !matches {
        return Err(error(StatusCode::UNAUTHORIZED, "invalid_password"));
    }
    let proof = opaque("dpr_");
    let stored = state
        .storage
        .account_deletion()
        .issue_proof(
            attempt_id,
            user_id,
            session_id,
            &digest(&proof),
            Utc::now() + Duration::seconds(PROOF_TTL_SECS as i64),
        )
        .await
        .map_err(|_| HealthError::unavailable())?;
    if !stored {
        return Err(HealthError::invalid_grant());
    }
    Ok(Json(DeletionOtpVerifyResponse {
        proof_token: proof,
        scope: scope.to_string(),
        action: action.to_string(),
        expires_in: PROOF_TTL_SECS,
    }))
}

async fn active_user(state: &AppState, user_id: Uuid) -> Result<treato_common::User, HealthError> {
    state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(|_| HealthError::unavailable())?
        .filter(|user| user.status == treato_common::UserStatus::Active)
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "account_disabled"))
}

/// The verified phone and real verified email a code could go to.
fn verified_contacts(user: &treato_common::User) -> (Option<String>, Option<String>) {
    let phone = user
        .phone
        .as_deref()
        .filter(|phone| user.phone_verified && valid_verified_phone(phone))
        .map(str::to_string);
    let email = Some(user.email.trim().to_lowercase()).filter(|email| {
        user.email_verified
            && email.contains('@')
            && !PLACEHOLDER_EMAIL_DOMAINS
                .iter()
                .any(|domain| email.ends_with(domain))
    });
    (phone, email)
}

fn reject_impersonation(claims: &Claims) -> Result<(), HealthError> {
    if claims.act.is_some() || claims.impersonator_id.is_some() {
        return Err(error(StatusCode::FORBIDDEN, "impersonation_not_allowed"));
    }
    Ok(())
}

async fn ensure_live_session(
    state: &AppState,
    user_id: Uuid,
    session_id: Uuid,
) -> Result<(), HealthError> {
    let session = state
        .storage
        .sessions()
        .get(session_id)
        .await
        .map_err(|_| HealthError::unavailable())?
        .filter(|session| {
            session.user_id == user_id && !session.is_revoked && session.expires_at > Utc::now()
        })
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "session_invalid"))?;
    let _ = session;
    Ok(())
}

fn start_response(
    challenge: &DeletionOtpChallenge,
    other_channel: Option<&'static str>,
) -> DeletionOtpStartResponse {
    let destination = challenge
        .email
        .as_deref()
        .or(challenge.phone_e164.as_deref())
        .unwrap_or_default();
    let hint = mask_destination(destination);
    DeletionOtpStartResponse {
        challenge_id: challenge.id.to_string(),
        channel: if challenge.channel == "email" {
            "email"
        } else {
            "sms"
        },
        destination_hint: hint.clone(),
        phone_hint: hint,
        other_channel,
        expires_in: challenge
            .expires_at
            .signed_duration_since(Utc::now())
            .num_seconds()
            .max(0) as u64,
    }
}

fn subject(claims: &Claims) -> Result<Uuid, HealthError> {
    Uuid::parse_str(&claims.sub).map_err(|_| HealthError::invalid_request())
}

fn session_id(claims: &Claims) -> Result<Uuid, HealthError> {
    claims
        .sid
        .as_deref()
        .and_then(|sid| Uuid::parse_str(sid).ok())
        .ok_or_else(|| {
            error(
                StatusCode::PRECONDITION_REQUIRED,
                "session_binding_required",
            )
        })
}

/// Liken (TRE-163) offers only whole-account deletion: a Liken session may mint a proof for
/// the `account` scope and nothing else (no Health-only or family proof from that app).
const LIKEN_AUDIENCE: &str = "liken";

fn client_scope_allowed(claims: &Claims, scope: &str) -> Result<(), HealthError> {
    let liken = claims
        .aud
        .as_ref()
        .is_some_and(|aud| aud.iter().any(|a| a == LIKEN_AUDIENCE));
    if liken && scope != "account" {
        return Err(HealthError::invalid_request());
    }
    Ok(())
}

fn validate_scope_action(
    scope: &str,
    action: &str,
) -> Result<(&'static str, &'static str), HealthError> {
    // "family" deletes one managed family profile; it is never cancelled with
    // a proof (undo needs none), so it exists only for "request".
    if !matches!(scope, "health" | "account" | "family")
        || !matches!(action, "request" | "cancel")
        || (scope == "family" && action != "request")
    {
        return Err(HealthError::invalid_request());
    }
    Ok((
        match scope {
            "health" => "health",
            "family" => "family",
            _ => "account",
        },
        if action == "request" {
            "request"
        } else {
            "cancel"
        },
    ))
}

fn valid_verified_phone(phone: &str) -> bool {
    phone.starts_with('+')
        && (8..=16).contains(&phone.len())
        && phone[1..].bytes().all(|byte| byte.is_ascii_digit())
}

fn mask_phone(phone: &str) -> String {
    let visible = phone
        .chars()
        .rev()
        .take(4)
        .collect::<String>()
        .chars()
        .rev()
        .collect::<String>();
    format!("••••{visible}")
}

/// "c••••@gmail.com" for emails, "••••1234" for phones.
fn mask_destination(value: &str) -> String {
    match value.split_once('@') {
        Some((local, domain)) => {
            let first = local.chars().next().map(String::from).unwrap_or_default();
            format!("{first}••••@{domain}")
        }
        None => mask_phone(value),
    }
}

fn generate_code() -> String {
    use rand::Rng;
    format!("{:06}", rand::thread_rng().gen_range(0..1_000_000u32))
}

/// Salted with the challenge id so equal codes never share a hash.
fn code_digest(challenge_id: Uuid, code: &str) -> String {
    digest(&format!("deletion-email-code:{challenge_id}:{code}"))
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

fn digest(value: &str) -> String {
    JwtService::hash_refresh_token(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_email_and_phone() {
        assert_eq!(mask_destination("chakra@gmail.com"), "c••••@gmail.com");
        assert_eq!(mask_destination("+919876543210"), "••••3210");
    }

    #[test]
    fn email_codes_are_six_digits_and_salted() {
        let code = generate_code();
        assert_eq!(code.len(), 6);
        assert!(code.bytes().all(|b| b.is_ascii_digit()));
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        assert_ne!(code_digest(a, "123456"), code_digest(b, "123456"));
        assert!(constant_time_eq(
            code_digest(a, "123456").as_bytes(),
            code_digest(a, "123456").as_bytes()
        ));
        assert!(!constant_time_eq(
            code_digest(a, "123456").as_bytes(),
            code_digest(a, "123457").as_bytes()
        ));
    }

    fn claims_for(aud: &[&str]) -> Claims {
        serde_json::from_value(serde_json::json!({
            "sub": "00000000-0000-0000-0000-000000000001",
            "iss": "https://auth.example.test",
            "iat": 0,
            "exp": 0,
            "aud": aud,
        }))
        .expect("claims")
    }

    #[test]
    fn liken_sessions_mint_only_account_proofs() {
        let liken = claims_for(&["liken"]);
        assert!(client_scope_allowed(&liken, "account").is_ok());
        assert!(client_scope_allowed(&liken, "health").is_err());
        assert!(client_scope_allowed(&liken, "family").is_err());
        let health = claims_for(&["treato-health"]);
        for scope in ["account", "health", "family"] {
            assert!(client_scope_allowed(&health, scope).is_ok(), "{scope}");
        }
    }

    #[test]
    fn family_scope_is_request_only() {
        assert_eq!(
            validate_scope_action("family", "request").ok(),
            Some(("family", "request"))
        );
        assert!(validate_scope_action("family", "cancel").is_err());
        assert_eq!(
            validate_scope_action("health", "cancel").ok(),
            Some(("health", "cancel"))
        );
        assert!(validate_scope_action("everything", "request").is_err());
    }
}
