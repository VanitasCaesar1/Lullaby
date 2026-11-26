use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Extension, Json,
};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use treato_auth_core::{verify_pkce, Claims, JwtService};
use treato_common::{
    mobile_auth::{
        valid_oauth_state, valid_pkce_challenge, valid_step_up_purpose, HEALTH_CLIENT_ID,
    },
    HealthSecurityTransaction,
};

use super::{
    health_otp::{error, opaque, required_header, HealthError},
    health_passkey::health_identity,
};
use crate::AppState;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct StepUpStartRequest {
    pub purpose: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub state: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct StepUpStartResponse {
    pub transaction_id: String,
    pub authorization_url: String,
    pub required_acr: &'static str,
    pub expires_at: chrono::DateTime<Utc>,
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct StepUpCompleteRequest {
    pub authorization_code: String,
    pub code_verifier: String,
}

#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct StepUpCompleteResponse {
    pub proof_token: String,
    pub purpose: String,
    pub expires_in: u64,
}

#[utoipa::path(
    post,
    path = "/v1/security/step-up",
    tag = "Health security",
    operation_id = "start_step_up",
    request_body = StepUpStartRequest,
    responses(
        (status = 201, description = "Open `authorization_url` in the system browser", body = StepUpStartResponse),
        (status = 400, description = "Invalid request", body = crate::openapi::HealthError),
        (status = 401, description = "Unauthorized", body = crate::openapi::HealthError),
        (status = 503, description = "Unavailable", body = crate::openapi::HealthError)
    ),
    security(("bearer" = []))
)]
pub async fn start_step_up(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Json(request): Json<StepUpStartRequest>,
) -> Result<impl IntoResponse, HealthError> {
    let idempotency_key = required_header(&headers, "idempotency-key")?;
    let (user_id, session_id) = health_identity(&claims)?;
    // This hosted page proves presence with a Health sign-in and records no method, so its proof
    // would not show that a passkey or the authenticator app made it. It is not written for a
    // purpose those alone may vouch for: use `POST /account/step-up` for them.
    if treato_common::mobile_auth::FACTOR_ONLY_STEP_UP_PURPOSES.contains(&request.purpose.as_str())
    {
        return Err(super::health_otp::error(
            StatusCode::BAD_REQUEST,
            "factor_proof_required",
        ));
    }
    if !valid_step_up_purpose(&request.purpose)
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
    let now = Utc::now();
    let transaction = HealthSecurityTransaction {
        id: opaque("sup_"),
        kind: "step_up".into(),
        user_id,
        session_id,
        purpose: Some(request.purpose.clone()),
        redirect_uri: request.redirect_uri.clone(),
        code_challenge: request.code_challenge.clone(),
        state: request.state.clone(),
        start_idempotency_key: idempotency_key,
        webauthn_state: None,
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
    let issuer = state.config.jwt.issuer.trim_end_matches('/');
    let authorization_url = format!(
        "{issuer}/oauth/authorize?client_id={HEALTH_CLIENT_ID}&response_type=code&scope={}&redirect_uri={}&code_challenge={}&code_challenge_method=S256&state={}&acr_values=urn%3Atreato%3Astrong&purpose={}",
        urlencoding::encode("health.session offline_access"),
        urlencoding::encode(&transaction.redirect_uri),
        urlencoding::encode(&transaction.code_challenge),
        urlencoding::encode(&transaction.state),
        "step_up",
    );
    Ok((
        StatusCode::CREATED,
        Json(StepUpStartResponse {
            transaction_id: transaction.id,
            authorization_url,
            required_acr: "urn:treato:strong",
            expires_at: transaction.expires_at,
        }),
    ))
}

#[utoipa::path(
    post,
    path = "/v1/security/step-up/{transaction_id}/complete",
    tag = "Health security",
    operation_id = "complete_health_step_up",
    request_body = StepUpCompleteRequest,
    params(("transaction_id" = String, Path)),
    responses(
        (status = 200, description = "Success", body = StepUpCompleteResponse),
        (status = 401, description = "Unauthorized", body = crate::openapi::HealthError),
        (status = 410, description = "Gone", body = crate::openapi::HealthError),
        (status = 503, description = "Unavailable", body = crate::openapi::HealthError)
    ),
    security(("bearer" = []))
)]
pub async fn complete_step_up(
    State(state): State<AppState>,
    Extension(claims): Extension<Claims>,
    Path(transaction_id): Path<String>,
    headers: HeaderMap,
    Json(request): Json<StepUpCompleteRequest>,
) -> Result<Json<StepUpCompleteResponse>, HealthError> {
    let idempotency_key = required_header(&headers, "idempotency-key")?;
    let (user_id, session_id) = health_identity(&claims)?;
    let transaction = state
        .storage
        .health()
        .get_security_transaction(&transaction_id)
        .await
        .map_err(|_| HealthError::unavailable())?
        .filter(|transaction| transaction.kind == "step_up")
        .ok_or_else(|| error(StatusCode::GONE, "transaction_expired"))?;
    if transaction.expires_at <= Utc::now()
        || !verify_pkce(&request.code_verifier, &transaction.code_challenge, "S256")
            .unwrap_or(false)
    {
        return Err(HealthError::invalid_grant());
    }
    let proof = opaque("spt_");
    let purpose = transaction
        .purpose
        .clone()
        .ok_or_else(HealthError::invalid_request)?;
    let response = StepUpCompleteResponse {
        proof_token: proof.clone(),
        purpose,
        expires_in: 300,
    };
    let stored = state
        .storage
        .health()
        .complete_step_up(
            &transaction_id,
            user_id,
            session_id,
            &idempotency_key,
            &request.authorization_code,
            &JwtService::hash_refresh_token(&request.authorization_code),
            &JwtService::hash_refresh_token(&proof),
            Utc::now() + Duration::minutes(5),
            serde_json::to_value(&response).map_err(|_| HealthError::unavailable())?,
        )
        .await
        .map_err(|_| HealthError::unavailable())?
        .ok_or_else(HealthError::invalid_grant)?;
    Ok(Json(
        serde_json::from_value(stored).map_err(|_| HealthError::unavailable())?,
    ))
}

#[cfg(test)]
mod tests {
    use treato_common::mobile_auth::valid_step_up_purpose;

    #[test]
    fn every_contract_step_up_purpose_is_accepted() {
        for purpose in [
            "health_data_export",
            "account_delete",
            "password_change",
            "email_change",
            "phone_change",
            "passkey_change",
            "mfa_change",
            "revoke_other_sessions",
        ] {
            assert!(valid_step_up_purpose(purpose));
        }
    }
}
