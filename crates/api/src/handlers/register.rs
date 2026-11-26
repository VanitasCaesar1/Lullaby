use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use lullaby_common::User;
use lullaby_core::PasswordService;
use serde::{Deserialize, Serialize};
use validator::Validate;

use crate::sanitize;
use crate::AppState;

#[derive(Debug, Deserialize, Validate)]
pub struct RegisterRequest {
    #[validate(email(message = "Invalid email address"))]
    #[validate(length(max = 254, message = "Email must not exceed 254 characters"))]
    pub email: String,
    #[validate(length(min = 8, message = "Password must be at least 8 characters"))]
    pub password: String,
    #[validate(length(max = 100, message = "Name must not exceed 100 characters"))]
    pub name: Option<String>,
    /// Turnstile token; required when the sign-in experience enables captcha.
    #[serde(default)]
    pub captcha_token: Option<String>,
    /// Registered native client id; lets first-party native apps skip the captcha.
    #[serde(default)]
    pub client_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct RegisterResponse {
    pub id: String,
    pub email: String,
    pub message: String,
    /// Present only in `warn` breach mode: `["password_breached"]`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct ErrorResponse {
    pub error: String,
}

/// Whether `email` is a test address this route may create: one on a reserved `.invalid` domain
/// (RFC 2606), which no mailbox can ever have. So the route can never take a real person's
/// address, even on a server where it is open by mistake.
pub fn is_test_address(email: &str) -> bool {
    email
        .trim()
        .rsplit_once('@')
        .is_some_and(|(local, domain)| {
            !local.is_empty()
                && domain.len() > ".invalid".len()
                && domain.to_ascii_lowercase().ends_with(".invalid")
        })
}

/// `POST /register`: create a **test** account from an email and a password, with no emailed
/// code. 404 unless the server opens it (`config.security.test_account_register`, env
/// `AUTH_ENABLE_UNVERIFIED_REGISTER=1`, set on the DEV sign-in service only for the e2e scripts
/// that create test accounts); 400 for an address that is not on a `.invalid` domain. The
/// account's address counts as verified (nobody else can hold it), so password sign-in, which
/// needs a proven address, accepts it.
pub async fn register(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> Result<Json<RegisterResponse>, (StatusCode, Json<ErrorResponse>)> {
    if !state.config.security.test_account_register {
        return Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "Sign up with a code sent to your email: POST /register/email/start"
                    .to_string(),
            }),
        ));
    }
    if !is_test_address(&req.email) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "This route creates test accounts on a .invalid domain only".to_string(),
            }),
        ));
    }
    super::sign_in_experience::require_captcha(
        &state,
        &headers,
        req.client_id.as_deref(),
        req.captcha_token.as_deref(),
    )
    .await
    .map_err(super::sign_in_experience::plain_error)?;
    // Validate request
    if let Err(e) = req.validate() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: e.to_string(),
            }),
        ));
    }

    // Enforce password policy
    let policy = super::sign_in_experience::password_policy(&state).await;
    if let Err(violations) = policy.validate(&req.password) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: violations.join("; "),
            }),
        ));
    }

    // Known-breach check (after the policy, before hashing)
    let breach_warning = super::check_breach(&state, &req.password)
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: e.into_message(),
                }),
            )
        })?;

    // Hash password
    let password_hash = PasswordService::hash_async(req.password.clone())
        .await
        .map_err(|e| {
            tracing::error!("Failed to hash password: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to process registration".to_string(),
                }),
            )
        })?;

    // Create user — sanitize user-provided fields
    let mut user = User::new(req.email.trim().to_lowercase(), password_hash);
    user.name = sanitize::clean_opt(&req.name);
    // A `.invalid` address belongs to nobody, so the test account may sign in with it.
    user.email_verified = true;

    // NH3 FIX: Return identical 200 response for both new and existing emails.
    // The old code returned 409 Conflict which revealed account existence via status code.
    // Google, Apple, and Microsoft all return 200 with "Check your email" for both cases.
    let is_duplicate = match state.storage.users().create(&user).await {
        Ok(()) => false,
        Err(lullaby_common::Error::UserAlreadyExists) => {
            tracing::info!(
                email = %lullaby_common::redact::redact(&user.email),
                "Registration attempt for existing email"
            );
            true
        }
        Err(e) => {
            tracing::error!("Failed to create user: {}", e);
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Failed to create account".to_string(),
                }),
            ));
        }
    };

    if is_duplicate {
        // Same response as a new account, id included: the id `User::new` generated for the
        // row that was never stored. An empty id here told a caller the email had an account.
        return Ok(Json(RegisterResponse {
            id: user.id.to_string(),
            email: user.email.clone(),
            message: "Registration successful. Please check your email.".to_string(),
            warnings: super::warnings(breach_warning),
        }));
    }

    tracing::info!(user_id = %user.id, "User registered");

    // Audit: record account creation
    let audit = lullaby_common::AuditLog::new(user.id, lullaby_common::AuditAction::AccountCreated)
        .with_details("Registered via the test-account route (.invalid address)");
    let _ = state.storage.audit().record_audit(&audit).await;

    // Hooks: the AccountCreated row above fires `User.Created`; this one fires `PostRegister`.
    let registered = lullaby_common::audit::AuditEvent::new(
        lullaby_common::audit::key::INTERACTION_REGISTER_SUBMIT,
    )
    .actor(lullaby_common::audit::AuditActor::user(user.id))
    .target(lullaby_common::audit::AuditTarget::new("user", user.id));
    let _ = state.storage.audit().record_event(&registered).await;

    // Welcome email (async, non-blocking)
    {
        let es = state.email_service.clone();
        let email = user.email.clone();
        let name = user.name.clone();
        tokio::spawn(async move {
            let _ = es.send_welcome(&email, name.as_deref()).await;
        });
    }

    Ok(Json(RegisterResponse {
        id: user.id.to_string(),
        email: user.email.clone(),
        message: "Registration successful. Please check your email.".to_string(),
        warnings: super::warnings(breach_warning),
    }))
}

#[cfg(test)]
mod tests {
    use super::is_test_address;

    #[test]
    fn only_reserved_invalid_addresses_are_test_addresses() {
        assert!(is_test_address("run-dr-30oct@lullaby.invalid"));
        assert!(is_test_address(" a@b.INVALID "));
        for real in [
            "dr.priyasharma@lullaby.test",
            "ceo@lullaby.test",
            "a@invalid",
            "a@.invalid",
            "@x.invalid",
            "a@x.invalid.com",
            "no-at-sign.invalid",
        ] {
            assert!(!is_test_address(real), "{real}");
        }
    }
}
