//! The client-credentials grant for an organization's machine app (Wave 4, M3a; design Item 3,
//! "Token"). `handle_client_credentials` hands every client id that starts with `m2m_` here
//! before it looks at `oauth_clients`: that prefix is reserved, so an app is never a client row.
//!
//! The secret is `tsm_<live|dev>_<credential id>.<secret>`. The credential is found by its id
//! **and** the client id, the SHA-256 of the secret is compared with the stored digest in constant
//! time, and an unknown id is compared against a dummy digest so the work does not say whether the
//! id exists. Every refusal is the same `401 invalid_client` with the same text: a wrong secret, an
//! unknown or revoked or expired credential, a disabled app, an organization that is not active,
//! a secret with the wrong marker or shape. Failures are counted per client id **and** address
//! (10 in 15 minutes), because client ids are public (`azp` in every token): a counter on the id
//! alone would let a stranger lock a hospital's integration out. A locked address is refused
//! before anything is checked.
//!
//! The token (`OrgM2mClaims`, issuer `<issuer>/m2m`, audience `treato-api`, signed by the ring's
//! active key) is recorded like a machine client's, so `/introspect` and the developer middleware
//! can see it. Its scopes are the requested subset of the app's scopes that the registry has not
//! retired.

use axum::{http::HeaderMap, http::StatusCode, Json};
use chrono::{Duration, Utc};
use treato_auth_core::api_key::{self, SecretKind};
use treato_auth_core::JwtService;
use treato_common::{TokenInfo, TokenType};

use super::token::{token_error, TokenErrorResponse, TokenRequest, TokenResponse};
use crate::AppState;

type TokenFailure = (StatusCode, Json<TokenErrorResponse>);

/// The one answer to every bad credential.
fn invalid_client() -> TokenFailure {
    token_error(
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        Some("Invalid client credentials"),
    )
}

fn server_error(text: &str) -> TokenFailure {
    token_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "server_error",
        Some(text),
    )
}

/// `client_credentials` for `client_id` (an `m2m_` id) with `client_secret`.
pub(super) async fn grant(
    state: &AppState,
    headers: &HeaderMap,
    req: &TokenRequest,
    client_id: &str,
    client_secret: Option<&str>,
) -> Result<Json<TokenResponse>, TokenFailure> {
    let counter = state.public_rate_limiter.m2m_failures();
    let ip = crate::client_ip::from_headers(headers);
    let counter_key = format!(
        "{client_id}:{}",
        if ip.is_empty() { "unknown" } else { &ip }
    );
    if counter.is_locked(&state.cache, &counter_key).await {
        tracing::warn!(client_id = %client_id, "Machine app locked out for this address");
        return Err(invalid_client());
    }

    let usable = match check_credential(state, client_id, client_secret).await? {
        Some(found) => found,
        None => {
            counter.record(&state.cache, &counter_key).await;
            tracing::warn!(client_id = %client_id, "Machine app credential refused");
            return Err(invalid_client());
        }
    };

    // Granted scopes: what the app holds, minus what the registry retired, then the requested
    // subset. A scope the app does not hold is `invalid_scope` even when it is registered.
    let live = state
        .storage
        .developer_scopes()
        .active_among(&usable.app_scopes)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Failed to read the scope registry");
            server_error("Internal error")
        })?;
    let scopes: Vec<String> = match req.scope.as_deref() {
        Some(wanted) => {
            let wanted: Vec<String> = wanted.split_whitespace().map(String::from).collect();
            if wanted.is_empty() || !wanted.iter().all(|s| live.contains(s)) {
                return Err(token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_scope",
                    Some("Requested scope exceeds the app's scopes"),
                ));
            }
            let mut seen = std::collections::HashSet::new();
            wanted
                .into_iter()
                .filter(|s| seen.insert(s.clone()))
                .collect()
        }
        None => live,
    };
    if scopes.is_empty() {
        return Err(token_error(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            Some("The app has no scope that is still available"),
        ));
    }

    let access_token = state
        .jwt_service
        .create_org_m2m_token(client_id, usable.organization_id, &scopes)
        .map_err(|e| {
            tracing::error!(error = %e, "Failed to sign an organization M2M token");
            token_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "server_error",
                Some("Temporarily unavailable"),
            )
        })?;

    // The record carries the scopes; a token without it would be refused later, and handing it
    // out would hide the failure from the caller.
    let now = Utc::now();
    let record = TokenInfo {
        token_hash: JwtService::hash_refresh_token(&access_token),
        token_type: TokenType::Access,
        client_id: client_id.to_string(),
        user_id: uuid::Uuid::nil(),
        scopes: scopes.clone(),
        created_at: now,
        expires_at: now + Duration::seconds(state.config.jwt.access_token_ttl_secs as i64),
        revoked: false,
    };
    if let Err(e) = state.storage.tokens().create(&record).await {
        tracing::error!(client_id = %client_id, error = %e, "Failed to record an organization M2M token");
        return Err(token_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "server_error",
            Some("Temporarily unavailable"),
        ));
    }
    if let Err(e) = state
        .storage
        .machine_apps()
        .touch_credential(&usable.credential_id)
        .await
    {
        tracing::warn!(client_id = %client_id, error = %e, "Failed to record a credential use");
    }
    tracing::info!(client_id = %client_id, "Token issued to an organization machine app");

    Ok(Json(TokenResponse {
        access_token,
        token_type: "Bearer".to_string(),
        expires_in: state.config.jwt.access_token_ttl_secs,
        refresh_token: None,
        id_token: None,
        scope: Some(scopes.join(" ")),
        refresh_inactivity_expires_in: None,
        refresh_absolute_expires_at: None,
        session_id: None,
        refresh_family_id: None,
    }))
}

/// The credential row when the secret is right and the credential, the app and the organization
/// are all in good standing; `None` for every other case, after the same work (a digest
/// comparison against the stored one, or against a dummy for an unknown id). A storage failure is
/// a `500`, never a refusal that counts against the caller.
async fn check_credential(
    state: &AppState,
    client_id: &str,
    client_secret: Option<&str>,
) -> Result<Option<treato_storage::machine_apps::CredentialForToken>, TokenFailure> {
    let marker = state.config.deployment.key_marker();
    let parsed = client_secret
        .and_then(|secret| api_key::parse(SecretKind::MachineSecret, marker, secret).ok());
    let Some(parsed) = parsed else {
        // Not a secret of this deployment: nothing to look up. The comparison still runs so a
        // malformed secret costs what a wrong one does.
        let _ = api_key::digests_match(api_key::dummy_hash(), api_key::dummy_hash());
        return Ok(None);
    };
    let found = state
        .storage
        .machine_apps()
        .credential_for_token(&parsed.id, client_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "Failed to look up a machine credential");
            server_error("Internal error")
        })?;
    let stored: &[u8] = found
        .as_ref()
        .map(|c| c.secret_hash.as_slice())
        .unwrap_or(api_key::dummy_hash());
    let matches = api_key::digests_match(stored, &parsed.secret_hash);
    Ok(found.filter(|c| matches && c.is_usable(Utc::now())))
}
