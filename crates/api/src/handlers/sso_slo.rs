//! IdP-initiated SAML single logout (enterprise SSO phase C, C7):
//! `GET` and `POST /sso/saml/:org_slug/slo`.
//!
//! The request is verified (`treato_auth_core::saml_slo`: the IdP's signature over the exact
//! octets or xmlsec's reduce, issuer, destination, freshness) **before** anything it names is
//! looked at, and its id is claimed in the cache only after that, for ten minutes. Then every
//! live session of the named person that is bound to this organization ends, in one transaction
//! with the deletion of the IdP-session rows that named them; sessions bound to another
//! organization and unbound ones are untouched. `SessionIndex` is read and ignored (design Q3).
//!
//! **Every refusal and every no-effect answer is the same neutral page** (`200`, "You can close
//! this window"): an unknown organization, a connection with no SP key, a request that fails any
//! check, a replay, an exceeded limit, a person Treato has no session for. A request that names
//! nobody Treato knows is answered exactly as one that names somebody. Only a verified request
//! gets the signed `LogoutResponse`, as a `303` to the IdP's stored logout URL (validated again
//! here, never taken from the request); with no usable URL the sessions still end (the IdP signed
//! the request) and the answer is the neutral page.
//!
//! The route is in the `sso` rate tier by address, and charges its own per-organization limiter
//! (`sso_slo_org`); it never touches the sign-in budget (`sso_org`). With
//! `ENTERPRISE_SSO_ENABLED` off it does nothing (no SSO session can exist then).

use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode, Uri},
    response::{IntoResponse, Response},
    Form,
};
use chrono::Utc;
use serde::Deserialize;

use treato_auth_core::saml::{self, sp_entity_id};
use treato_auth_core::saml_slo::{self, Context, LogoutRequest, Refusal};
use treato_common::audit::{key as audit_key, AuditEvent, AuditTarget};
use treato_common::{Organization, SamlConfig, SsoConfig};

use super::sso::base_url;
use crate::AppState;

/// How long a logout request's id stays claimed.
const REPLAY_TTL_SECS: u64 = 10 * 60;
/// One `LogoutRefused` audit row a minute for an organization and reason.
const REFUSED_AUDIT_WINDOW_SECS: u64 = 60;

#[derive(Debug, Deserialize)]
pub struct SloForm {
    #[serde(rename = "SAMLRequest")]
    pub saml_request: Option<String>,
    #[serde(rename = "RelayState")]
    pub relay_state: Option<String>,
}

/// The page every refusal and every no-effect answer shows.
fn neutral() -> Response {
    let mut response = (
        StatusCode::OK,
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Signed out</title></head>\
         <body><p>You can close this window.</p></body></html>",
    )
        .into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn redirect_to(url: &str) -> Response {
    let Ok(location) = HeaderValue::from_str(url) else {
        return neutral();
    };
    let mut response = StatusCode::SEE_OTHER.into_response();
    let headers = response.headers_mut();
    headers.insert(header::LOCATION, location);
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// `GET /sso/saml/:org_slug/slo`: the Redirect binding. The signed octets come from the raw query
/// string, never from a parsed and re-encoded one.
pub async fn saml_slo_redirect(
    State(state): State<AppState>,
    Path(org_slug): Path<String>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let query = uri.query().unwrap_or_default();
    // A visit with no request in it is not a logout.
    if !query.split('&').any(|p| p.starts_with("SAMLRequest=")) {
        return neutral();
    }
    slo(&state, &org_slug, &headers, Input::Redirect(query)).await
}

/// `POST /sso/saml/:org_slug/slo`: the POST binding (`SAMLRequest` is base64 XML with an enveloped
/// signature). The answer is still the Redirect binding.
pub async fn saml_slo_post(
    State(state): State<AppState>,
    Path(org_slug): Path<String>,
    headers: HeaderMap,
    Form(form): Form<SloForm>,
) -> Response {
    let Some(request) = form
        .saml_request
        .as_deref()
        .filter(|r| !r.trim().is_empty())
    else {
        return neutral();
    };
    slo(
        &state,
        &org_slug,
        &headers,
        Input::Post {
            request,
            relay_state: form.relay_state.as_deref(),
        },
    )
    .await
}

enum Input<'a> {
    Redirect(&'a str),
    Post {
        request: &'a str,
        relay_state: Option<&'a str>,
    },
}

async fn slo(state: &AppState, org_slug: &str, headers: &HeaderMap, input: Input<'_>) -> Response {
    // No SSO sessions exist while SSO is off: nothing to end, nothing to answer.
    if super::sso::require_enabled(state).is_err() {
        return neutral();
    }
    let Ok(Some(org)) = state
        .storage
        .organizations()
        .get_organization_by_slug(org_slug)
        .await
    else {
        return neutral();
    };
    // The per-organization budget of logout requests, spent before any verification work.
    if !state
        .public_rate_limiter
        .sso_slo_org()
        .check_shared(&state.cache, &org.id.to_string())
        .await
    {
        tracing::warn!(org_id = %org.id, "SAML logout requests of an organization exceeded");
        return neutral();
    }
    if super::organizations::require_active_for_sign_in(&org).is_err() {
        return neutral();
    }
    let Some(SsoConfig::Saml(config)) = org.sso_config.clone() else {
        refused(state, headers, &org, "no_connection").await;
        return neutral();
    };
    // Without an active SP key the endpoint does nothing: there is nothing to sign the answer with.
    let keys = match state.saml_keys.keys_for(org.id).await {
        Ok(Some(keys)) => keys,
        Ok(None) => {
            refused(state, headers, &org, "no_connection").await;
            return neutral();
        }
        Err(e) => {
            tracing::error!(org_id = %org.id, error = %e, "SP keys could not be read for a logout");
            return neutral();
        }
    };
    let Ok(certificates) = saml::idp_certificates_der(&config) else {
        refused(state, headers, &org, "no_connection").await;
        return neutral();
    };
    let destination = saml::sp_slo_url(base_url(state), &org.slug);
    let ctx = Context {
        idp_entity_id: &config.idp_entity_id,
        destination: &destination,
        idp_certificates: &certificates,
        now: Utc::now(),
    };
    let (request, relay_state) = match input {
        Input::Redirect(query) => match saml_slo::verify_redirect(query, &ctx) {
            Ok(v) => (v.request, v.relay_state),
            Err(reason) => return refuse(state, headers, &org, reason).await,
        },
        Input::Post {
            request,
            relay_state,
        } => {
            // xmlsec is CPU-bound C code on attacker-sized input: not on an async worker. A
            // panic in it is a malformed request, like any other refusal.
            let (message, certs, idp, dest, now) = (
                request.to_string(),
                certificates.clone(),
                config.idp_entity_id.clone(),
                destination.clone(),
                ctx.now,
            );
            let verified = tokio::task::spawn_blocking(move || {
                saml_slo::verify_post(
                    &message,
                    &Context {
                        idp_entity_id: &idp,
                        destination: &dest,
                        idp_certificates: &certs,
                        now,
                    },
                )
            })
            .await
            .unwrap_or_else(|e| {
                tracing::error!(org_id = %org.id, error = %e, "SAML logout verification task failed");
                Err(Refusal::Malformed)
            });
            match verified {
                Ok(v) => (v, relay_state.map(str::to_string)),
                Err(reason) => return refuse(state, headers, &org, reason).await,
            }
        }
    };

    // The signature held: claim the request id (an unsigned request can never burn a real id).
    // A cache that cannot be reached refuses the request, like the ACS.
    let key = format!("saml:logout:{}:{}", org.id, request.id);
    match state.cache.set_if_absent(&key, "1", REPLAY_TTL_SECS).await {
        Ok(true) => {}
        Ok(false) => {
            refused(state, headers, &org, "replayed").await;
            return neutral();
        }
        Err(e) => {
            tracing::error!(org_id = %org.id, error = %e, "SAML logout replay guard unavailable");
            return neutral();
        }
    }

    if let Err(e) = end_sessions(state, headers, &org, &request).await {
        // The request was good and nothing ended: give the id back so the IdP's retry is honoured
        // (it would otherwise be refused as a replay, then as stale), and say so with a 503, which
        // an IdP may retry. Only a verified request ever reaches this, so it tells an outsider
        // nothing.
        tracing::error!(org_id = %org.id, error = %e.message(), "SAML logout could not end the sessions");
        if let Err(release) = state.cache.delete(&key).await {
            tracing::error!(org_id = %org.id, error = %release, "SAML logout claim could not be released");
        }
        let mut response = neutral();
        *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
        return response;
    }
    answer(
        state,
        &org,
        &config,
        &keys,
        &request,
        relay_state.as_deref(),
    )
}

/// Audit a refusal (throttled) and answer the neutral page.
async fn refuse(
    state: &AppState,
    headers: &HeaderMap,
    org: &Organization,
    reason: Refusal,
) -> Response {
    refused(state, headers, org, reason.code()).await;
    neutral()
}

/// `Organization.Sso.LogoutRefused`, at most one row a minute for an organization and reason. The
/// throttle uses the cache; when the cache cannot be reached the row is not written (the request
/// is refused anyway, and a flood of audit rows is worse than a missed one).
async fn refused(state: &AppState, headers: &HeaderMap, org: &Organization, reason: &'static str) {
    let key = format!("saml:logout_refused:{}:{reason}", org.id);
    match state
        .cache
        .set_if_absent(&key, "1", REFUSED_AUDIT_WINDOW_SECS)
        .await
    {
        Ok(true) => {
            let event = AuditEvent::new(audit_key::ORGANIZATION_SSO_LOGOUT_REFUSED)
                .org(org.id)
                .target(AuditTarget::new("organization", org.id))
                .context_from(None, None, super::consents::request_id(headers).as_deref())
                .metadata(serde_json::json!({ "reason": reason }));
            super::consents::record_event(state, event).await;
        }
        Ok(false) => {}
        Err(e) => {
            tracing::warn!(org_id = %org.id, error = %e, "logout refusal audit skipped: no cache")
        }
    }
    tracing::warn!(org_id = %org.id, reason, "SAML logout request refused");
}

/// End every session of the named person that is bound to this organization, and record it. A
/// person Treato has no row for ends nothing, and is answered exactly the same way.
async fn end_sessions(
    state: &AppState,
    headers: &HeaderMap,
    org: &Organization,
    request: &LogoutRequest,
) -> Result<(), crate::error::ApiError> {
    let hash = state
        .protection_key
        .idp_session_key(org.id, &request.name_id);
    let mut tx = state.storage.begin().await?;
    let ended = state
        .storage
        .sso_idp_sessions()
        .end_in(&mut tx, org.id, &hash)
        .await?;
    tx.commit()
        .await
        .map_err(crate::error::ApiError::internal_from)?;
    if ended.users.is_empty() {
        // Counted in the log, never audited: it is what a rotated PROTECTION_KEY looks like.
        tracing::info!(org_id = %org.id, "sso_slo_no_identity");
        return Ok(());
    }
    let event = AuditEvent::new(audit_key::ORGANIZATION_SSO_SESSIONS_ENDED)
        .org(org.id)
        .target(AuditTarget::new("organization", org.id))
        .context_from(None, None, super::consents::request_id(headers).as_deref())
        .metadata(serde_json::json!({ "count": ended.sessions }));
    super::consents::record_event(state, event).await;
    Ok(())
}

/// The answer to a verified request: a `303` to the connection's stored logout URL with a signed
/// `LogoutResponse`, or the neutral page when there is no usable URL.
fn answer(
    state: &AppState,
    org: &Organization,
    config: &SamlConfig,
    keys: &treato_auth_core::saml_keys::SpKeys,
    request: &LogoutRequest,
    relay_state: Option<&str>,
) -> Response {
    // Validated again at use: a stored row may hold anything.
    let Some(url) = config
        .idp_slo_url
        .as_deref()
        .filter(|u| saml::validate_https_endpoint(u).is_ok())
    else {
        return neutral();
    };
    let sp_entity = sp_entity_id(base_url(state), &org.slug);
    match saml_slo::logout_response_url(url, &request.id, relay_state, &sp_entity, keys, Utc::now())
    {
        Ok(redirect) => redirect_to(redirect.as_str()),
        Err(e) => {
            tracing::error!(org_id = %org.id, error = %e, "SAML logout response could not be built");
            neutral()
        }
    }
}
