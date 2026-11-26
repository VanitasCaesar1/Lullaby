use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    Extension, Json,
};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use treato_auth_core::{verify_pkce, Claims, RegistrationState};
use treato_common::{
    mobile_auth::{valid_oauth_state, valid_pkce_challenge, HEALTH_CLIENT_ID},
    HealthSecurityTransaction,
};
use uuid::Uuid;

use super::health_otp::{error, opaque, required_header, HealthError};
use crate::AppState;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct EnrollmentStartRequest {
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub state: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct EnrollmentStartResponse {
    pub transaction_id: String,
    pub authorization_url: String,
    pub expires_at: chrono::DateTime<Utc>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct EnrollmentCompleteRequest {
    pub enrollment_code: String,
    pub code_verifier: String,
}

#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct EnrollmentCompleteResponse {
    pub enrolled: bool,
    pub enrolled_at: chrono::DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct HostedEnrollmentQuery {
    pub transaction_id: String,
}

#[derive(Debug, Deserialize)]
pub struct HostedEnrollmentFinishRequest {
    pub transaction_id: String,
    pub credential: serde_json::Value,
}

#[derive(Debug, Serialize)]
pub struct HostedEnrollmentFinishResponse {
    pub redirect_uri: String,
}

#[utoipa::path(
    post,
    path = "/v1/security/passkey-enrollments",
    tag = "Health security",
    operation_id = "start_enrollment",
    request_body = EnrollmentStartRequest,
    responses(
        (status = 201, description = "Open `authorization_url` in the system browser", body = EnrollmentStartResponse),
        (status = 400, description = "Invalid request", body = crate::openapi::HealthError),
        (status = 401, description = "Unauthorized", body = crate::openapi::HealthError),
        (status = 403, description = "`insufficient_assurance` (no recent sign-in), or `step_up_required` with `purpose: factor_enrol`: the account already has a passkey or an authenticator app, so a `factor_enrol` proof made by one of them (`POST /account/step-up`, `X-Treato-Step-Up`) is needed", body = crate::openapi::HealthError),
        (status = 503, description = "Unavailable", body = crate::openapi::HealthError)
    ),
    security(("bearer" = []))
)]
pub async fn start_enrollment(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Json(request): Json<EnrollmentStartRequest>,
) -> Result<impl IntoResponse, HealthError> {
    let idempotency_key = required_header(&headers, "idempotency-key")?;
    let (user_id, session_id) = health_identity(&claims)?;
    validate_enrollment_request(&state, &request).await?;
    let metadata = state
        .storage
        .health()
        .health_session_metadata(session_id)
        .await
        .map_err(|_| HealthError::unavailable())?
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "session_invalid"))?;
    let fresh_otp = Utc::now() - metadata.authenticated_at <= Duration::minutes(5);
    let strong = metadata
        .strong_until
        .is_some_and(|until| until > Utc::now());
    if !fresh_otp && !strong {
        return Err(error(StatusCode::FORBIDDEN, "insufficient_assurance"));
    }
    let user = state
        .storage
        .users()
        .get(user_id)
        .await
        .map_err(|_| HealthError::unavailable())?
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "session_invalid"))?;
    // A start retried with the same idempotency key (a lost response) is a replay: answer the
    // transaction it reserved before anything is spent, so a proof the first call spent is not
    // asked for again and one the retry carries is not wasted. A key another account used is not
    // a replay and shows nothing of that transaction.
    if let Some(reserved) = state
        .storage
        .health()
        .security_transaction_by_start_key(&idempotency_key)
        .await
        .map_err(|_| HealthError::unavailable())?
    {
        if reserved.kind != "passkey_enrollment"
            || reserved.user_id != user_id
            || reserved.session_id != session_id
        {
            return Err(HealthError::invalid_request());
        }
        return Ok(enrollment_started(&state, &reserved));
    }
    let existing = super::passkey::load_stored_passkeys(&state, user.id)
        .await
        .map_err(|_| HealthError::unavailable())?;
    let display_name = user.name.as_deref().unwrap_or("Treato member");
    let (challenge, registration_state) = state
        .webauthn
        .start_registration(&user.id.to_string(), &user.email, display_name, &existing)
        .map_err(|_| HealthError::unavailable())?;
    // A recent Health sign-in is not enough to add a factor to an account that has one: a code
    // to the phone (a SIM swap) signs in with no second step when the only factor is a passkey,
    // and the passkey it adds would then mint every factor-change proof. Such an account needs a
    // `factor_enrol` proof made by a passkey or the app. A first factor needs none.
    let factor_proven = if user.has_passkeys() || user.has_totp() {
        super::step_up::spend_factor_change_proof(
            &state,
            &headers,
            user_id,
            Some(&claims),
            super::passkey::FACTOR_ENROL,
        )
        .await
        .map_err(|refusal| {
            if refusal.code() == super::console_guard::STEP_UP_REQUIRED {
                HealthError::step_up_required(super::passkey::FACTOR_ENROL)
            } else {
                HealthError::unavailable()
            }
        })?;
        true
    } else {
        false
    };
    let now = Utc::now();
    let transaction = HealthSecurityTransaction {
        id: opaque("pke_"),
        kind: "passkey_enrollment".into(),
        user_id,
        session_id,
        purpose: None,
        redirect_uri: request.redirect_uri,
        code_challenge: request.code_challenge,
        state: request.state,
        start_idempotency_key: idempotency_key,
        webauthn_state: Some(serde_json::json!({
            "challenge": challenge,
            "registration_state": registration_state,
            // The proof was spent at the start; the finish relies on it (`hosted_enrollment_finish`).
            "factor_proven": factor_proven,
        })),
        completion_code_hash: None,
        completion_idempotency_key: None,
        completion_response: None,
        completed_at: None,
        expires_at: now + Duration::minutes(5),
        created_at: now,
    };
    let transaction = state
        .storage
        .health()
        .reserve_security_transaction(&transaction)
        .await
        .map_err(|_| HealthError::unavailable())?;
    Ok(enrollment_started(&state, &transaction))
}

/// The `201` answer of a started enrolment.
fn enrollment_started(
    state: &AppState,
    transaction: &HealthSecurityTransaction,
) -> (StatusCode, Json<EnrollmentStartResponse>) {
    let issuer = state.config.jwt.issuer.trim_end_matches('/');
    (
        StatusCode::CREATED,
        Json(EnrollmentStartResponse {
            transaction_id: transaction.id.clone(),
            authorization_url: format!(
                "{issuer}/passkeys/enroll?transaction_id={}",
                urlencoding::encode(&transaction.id),
            ),
            expires_at: transaction.expires_at,
        }),
    )
}

pub async fn hosted_enrollment(
    State(state): State<AppState>,
    Query(query): Query<HostedEnrollmentQuery>,
) -> Result<Response, HealthError> {
    let transaction = state
        .storage
        .health()
        .get_security_transaction(&query.transaction_id)
        .await
        .map_err(|_| HealthError::unavailable())?
        .filter(|value| value.kind == "passkey_enrollment" && value.expires_at > Utc::now())
        .ok_or_else(|| error(StatusCode::GONE, "transaction_expired"))?;
    let challenge = transaction
        .webauthn_state
        .as_ref()
        .and_then(|value| value.get("challenge"))
        .ok_or_else(HealthError::unavailable)?;
    let challenge_json = serde_json::to_string(challenge)
        .map_err(|_| HealthError::unavailable())?
        .replace("</", "<\\/");
    let tx_json = serde_json::to_string(&transaction.id).map_err(|_| HealthError::unavailable())?;
    let nonce = opaque("");
    let html = format!(
        r#"<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Create passkey</title></head><body><main><h1>Create your Treato passkey</h1><p>Your device will ask you to confirm.</p><button id="create" type="button">Create passkey</button><p id="error" role="alert"></p></main><script nonce="{nonce}">
const tx={tx_json}; const options={challenge_json};
const decode=v=>Uint8Array.from(atob(v.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
const encode=v=>btoa(String.fromCharCode(...new Uint8Array(v))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
options.publicKey.challenge=decode(options.publicKey.challenge); options.publicKey.user.id=decode(options.publicKey.user.id);
if(options.publicKey.excludeCredentials) options.publicKey.excludeCredentials=options.publicKey.excludeCredentials.map(c=>({{...c,id:decode(c.id)}}));
document.getElementById('create').onclick=async()=>{{try{{const c=await navigator.credentials.create(options);const body={{transaction_id:tx,credential:{{id:c.id,rawId:encode(c.rawId),type:c.type,response:{{attestationObject:encode(c.response.attestationObject),clientDataJSON:encode(c.response.clientDataJSON)}},clientExtensionResults:c.getClientExtensionResults()}}}};const r=await fetch('/passkeys/enroll/finish',{{method:'POST',headers:{{'content-type':'application/json'}},body:JSON.stringify(body)}});const data=await r.json();if(!r.ok)throw new Error();location.assign(data.redirect_uri)}}catch(_){{document.getElementById('error').textContent='Passkey creation could not be completed.'}}}};
</script></body></html>"#
    );
    let mut response = Html(html).into_response();
    response.headers_mut().insert(
        "content-security-policy",
        HeaderValue::from_str(&format!("default-src 'self'; script-src 'nonce-{nonce}'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"))
            .map_err(|_| HealthError::unavailable())?,
    );
    Ok(response)
}

pub async fn hosted_enrollment_finish(
    State(state): State<AppState>,
    Json(request): Json<HostedEnrollmentFinishRequest>,
) -> Result<Json<HostedEnrollmentFinishResponse>, HealthError> {
    let transaction = state
        .storage
        .health()
        .get_security_transaction(&request.transaction_id)
        .await
        .map_err(|_| HealthError::unavailable())?
        .filter(|value| value.kind == "passkey_enrollment" && value.expires_at > Utc::now())
        .ok_or_else(|| error(StatusCode::GONE, "transaction_expired"))?;
    // Checked again here, with the account as it is now: a start made when the account had no
    // factor (so it spent no proof) must not add one beside a factor that has appeared since.
    let factor_proven = transaction
        .webauthn_state
        .as_ref()
        .and_then(|value| value.get("factor_proven"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if !factor_proven {
        let owner = state
            .storage
            .users()
            .get(transaction.user_id)
            .await
            .map_err(|_| HealthError::unavailable())?
            .ok_or_else(|| error(StatusCode::GONE, "transaction_expired"))?;
        if owner.has_passkeys() || owner.has_totp() {
            return Err(error(
                StatusCode::FORBIDDEN,
                "existing_factor_sign_in_required",
            ));
        }
    }
    let registration_state: RegistrationState = serde_json::from_value(
        transaction
            .webauthn_state
            .as_ref()
            .and_then(|value| value.get("registration_state"))
            .cloned()
            .ok_or_else(HealthError::unavailable)?,
    )
    .map_err(|_| HealthError::unavailable())?;
    let credential =
        serde_json::from_value(request.credential).map_err(|_| HealthError::invalid_request())?;
    let stored = state
        .webauthn
        .finish_registration(&registration_state, &credential, "Treato Health passkey")
        .map_err(|_| HealthError::invalid_request())?;
    let mut new_passkey = super::passkey::new_passkey_from_stored(&stored, None)
        .map_err(|_| HealthError::unavailable())?;
    // How it was enrolled (design §A.9): the Health session that started the transaction, its
    // sign-in methods and the factor that signed it in. A session with no metadata records the
    // methods as unknown.
    let methods = state
        .storage
        .health()
        .health_session_metadata(transaction.session_id)
        .await
        .map_err(|_| HealthError::unavailable())?
        .map(|metadata| metadata.authentication_methods);
    new_passkey.enrolment = match methods {
        Some(amr) => {
            super::factor_anchor::enrolment_record_for_session(&state, transaction.session_id, amr)
                .await
        }
        None => Default::default(),
    };
    // The finish is claimed first, so of any number of finishes of one transaction (one start, one
    // proof) exactly one goes on to add a credential.
    let enrollment_code = opaque("pec_");
    let code_hash = treato_auth_core::JwtService::hash_refresh_token(&enrollment_code);
    if !state
        .storage
        .health()
        .claim_security_finish(&transaction.id, &code_hash)
        .await
        .map_err(|_| HealthError::unavailable())?
    {
        return Err(error(StatusCode::GONE, "transaction_expired"));
    }
    // Decided with the account row locked: a start that spent no proof must not add a passkey
    // beside a factor that has appeared since.
    match state
        .storage
        .passkeys()
        .insert_checked(transaction.user_id, &new_passkey, factor_proven)
        .await
        .map_err(|_| HealthError::unavailable())?
    {
        treato_storage::PasskeyInsert::Added => {}
        treato_storage::PasskeyInsert::Duplicate => return Err(HealthError::invalid_request()),
        treato_storage::PasskeyInsert::FactorAppeared => {
            return Err(error(
                StatusCode::FORBIDDEN,
                "existing_factor_sign_in_required",
            ));
        }
    }
    super::passkey::audit_passkey(
        &state,
        transaction.user_id,
        treato_common::AuditAction::PasskeyAdded,
    )
    .await;
    let issuer = state.config.jwt.issuer.trim_end_matches('/');
    let separator = if transaction.redirect_uri.contains('?') {
        '&'
    } else {
        '?'
    };
    Ok(Json(HostedEnrollmentFinishResponse {
        redirect_uri: format!(
            "{}{separator}enrollment_code={}&state={}&iss={}",
            transaction.redirect_uri,
            urlencoding::encode(&enrollment_code),
            urlencoding::encode(&transaction.state),
            urlencoding::encode(issuer),
        ),
    }))
}

#[utoipa::path(
    post,
    path = "/v1/security/passkey-enrollments/{transaction_id}/complete",
    tag = "Health security",
    operation_id = "complete_enrollment",
    request_body = EnrollmentCompleteRequest,
    params(("transaction_id" = String, Path)),
    responses(
        (status = 200, description = "Success", body = EnrollmentCompleteResponse),
        (status = 401, description = "Unauthorized", body = crate::openapi::HealthError),
        (status = 410, description = "Gone", body = crate::openapi::HealthError),
        (status = 503, description = "Unavailable", body = crate::openapi::HealthError)
    ),
    security(("bearer" = []))
)]
pub async fn complete_enrollment(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(transaction_id): Path<String>,
    headers: HeaderMap,
    Json(request): Json<EnrollmentCompleteRequest>,
) -> Result<Json<EnrollmentCompleteResponse>, HealthError> {
    let idempotency_key = required_header(&headers, "idempotency-key")?;
    let (user_id, session_id) = health_identity(&claims)?;
    let transaction = state
        .storage
        .health()
        .get_security_transaction(&transaction_id)
        .await
        .map_err(|_| HealthError::unavailable())?
        .ok_or_else(|| error(StatusCode::GONE, "transaction_expired"))?;
    if !verify_pkce(&request.code_verifier, &transaction.code_challenge, "S256").unwrap_or(false) {
        return Err(HealthError::invalid_grant());
    }
    let response = EnrollmentCompleteResponse {
        enrolled: true,
        enrolled_at: Utc::now(),
    };
    let stored = state
        .storage
        .health()
        .complete_security_transaction(
            &transaction_id,
            user_id,
            session_id,
            &idempotency_key,
            &treato_auth_core::JwtService::hash_refresh_token(&request.enrollment_code),
            serde_json::to_value(&response).map_err(|_| HealthError::unavailable())?,
        )
        .await
        .map_err(|_| HealthError::unavailable())?
        .ok_or_else(HealthError::invalid_grant)?;
    Ok(Json(
        serde_json::from_value(stored).map_err(|_| HealthError::unavailable())?,
    ))
}

pub fn health_identity(claims: &Claims) -> Result<(Uuid, Uuid), HealthError> {
    let audience_ok = claims
        .aud
        .as_ref()
        .is_some_and(|aud| aud.iter().any(|item| item == HEALTH_CLIENT_ID));
    if !audience_ok || claims.scope.as_deref() != Some("health.session") {
        return Err(error(StatusCode::UNAUTHORIZED, "session_invalid"));
    }
    let user_id = Uuid::parse_str(&claims.sub)
        .map_err(|_| error(StatusCode::UNAUTHORIZED, "session_invalid"))?;
    let session_id = claims
        .sid
        .as_deref()
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or_else(|| error(StatusCode::UNAUTHORIZED, "session_invalid"))?;
    Ok((user_id, session_id))
}

async fn validate_enrollment_request(
    state: &AppState,
    request: &EnrollmentStartRequest,
) -> Result<(), HealthError> {
    if request.client_id != HEALTH_CLIENT_ID
        || request.code_challenge_method != "S256"
        || !valid_pkce_challenge(&request.code_challenge)
        || !valid_oauth_state(&request.state)
    {
        return Err(HealthError::invalid_request());
    }
    let valid_redirect = state
        .storage
        .clients()
        .get(HEALTH_CLIENT_ID)
        .await
        .map_err(|_| HealthError::unavailable())?
        .is_some_and(|client| client.is_redirect_uri_valid(&request.redirect_uri));
    if !valid_redirect {
        return Err(HealthError::invalid_request());
    }
    Ok(())
}
