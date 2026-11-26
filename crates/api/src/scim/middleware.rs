//! `scim_middleware`: everything a `/scim/v2/:directory_id/*` request passes before a handler.
//!
//! Order, each step refusing in SCIM's own shape:
//! 1. `SCIM_ENABLED` is false: a SCIM `404`, nothing else is looked at.
//! 2. The directory id in the path must be a UUID (else a SCIM `404`).
//! 3. The failed-authentication gate (`handlers::scim_limits`), keyed on (address, directory id),
//!    reads the cache only: a locked pair is `429` and a cache outage is `503`, both before any
//!    database read.
//! 4. A `tscim_` bearer token (the scheme word is case-insensitive). Its SHA-256 is looked up
//!    once; an unknown hash is remembered for five minutes so a repeat costs no database read.
//!    The stored hash is compared in constant time, and the token's directory must be the
//!    path's: a Treato JWT, a revoked token and another directory's token are all `401` and
//!    count as a failure.
//! 5. The per-token (600 a minute) and per-directory (1,200 a minute) budgets, then a paused
//!    directory (`503` with `Retry-After`).
//!
//! A request that passes carries a [`ScimContext`]. A request that fails after authentication
//! leaves one row in `scim_request_errors` (method, route, status, kind: no value, no address).

use axum::extract::{MatchedPath, Request, State};
use axum::http::{header, HeaderMap};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use subtle::ConstantTimeEq;
use treato_auth_core::JwtService;
use treato_storage::scim::NewRequestError;
use uuid::Uuid;

use super::errors::{ScimError, ScimErrorInfo};
use crate::handlers::scim_limits::{self, Refused};
use crate::AppState;

/// `tscim_` plus 43 base64url characters.
const TOKEN_PREFIX: &str = "tscim_";
const TOKEN_LEN: usize = 49;
/// What a paused directory tells the IdP to wait.
const PAUSED_RETRY_SECS: u64 = 300;

/// The authenticated directory of a SCIM request.
#[derive(Debug, Clone)]
pub struct ScimContext {
    pub directory_id: Uuid,
    pub organization_id: Uuid,
    /// `observing`, `authoritative` or `paused` as read with the token.
    pub state: String,
}

/// The directory id of a `/scim/v2/<id>/...` path.
fn directory_of(path: &str) -> Option<Uuid> {
    let rest = path.strip_prefix("/scim/v2/")?;
    Uuid::parse_str(rest.split('/').next()?).ok()
}

/// The token of an `Authorization: Bearer <token>` header, when it has the shape of one of ours.
fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    (token.len() == TOKEN_LEN && token.starts_with(TOKEN_PREFIX)).then_some(token)
}

fn refusal(r: Refused) -> ScimError {
    match r {
        Refused::Locked(secs) => ScimError::too_many(secs),
        Refused::Unavailable => ScimError::unavailable(
            30,
            "The service cannot check requests right now. Try again shortly.",
        ),
    }
}

/// A failed authentication: counted, then `401` (or `429`/`503` when counting says so).
async fn failed(state: &AppState, ip: &str, directory_id: Uuid) -> ScimError {
    match scim_limits::record_failure(state, ip, directory_id).await {
        Ok(()) => ScimError::unauthorized(),
        Err(r) => refusal(r),
    }
}

pub async fn scim_middleware(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    // With the flag off nothing is counted: nothing SCIM is reachable.
    if !state.config.security.scim_enabled {
        return ScimError::not_found("Not found.").into_response();
    }
    let response = authenticated(state, request, next).await;
    super::metrics::count(response.status());
    response
}

async fn authenticated(state: AppState, mut request: Request, next: Next) -> Response {
    let Some(directory_id) = directory_of(request.uri().path()) else {
        return ScimError::not_found("Not found.").into_response();
    };
    let ip = crate::client_ip::from_headers(request.headers());

    if let Err(r) = scim_limits::gate(&state, &ip, directory_id).await {
        return refusal(r).into_response();
    }

    let Some(token) = bearer_token(request.headers()) else {
        return failed(&state, &ip, directory_id).await.into_response();
    };
    let token_hash = JwtService::hash_refresh_token(token);
    match scim_limits::is_known_bad(&state, &token_hash).await {
        Ok(false) => {}
        Ok(true) => return failed(&state, &ip, directory_id).await.into_response(),
        Err(r) => return refusal(r).into_response(),
    }
    let found = match state.storage.scim().find_live_token(&token_hash).await {
        Ok(found) => found,
        Err(e) => {
            tracing::error!(error = %e, "SCIM token lookup failed");
            return ScimError::internal().into_response();
        }
    };
    let Some(auth) = found else {
        scim_limits::remember_bad(&state, &token_hash).await;
        return failed(&state, &ip, directory_id).await.into_response();
    };
    // The lookup is by hash; the compare below is the constant-time check of what was stored.
    let same_hash: bool = auth
        .token_hash
        .as_bytes()
        .ct_eq(token_hash.as_bytes())
        .into();
    if !same_hash || auth.directory_id != directory_id {
        return failed(&state, &ip, directory_id).await.into_response();
    }

    let limiter = &state.public_rate_limiter;
    for (tier, key) in [
        (limiter.scim_token(), auth.token_id.to_string()),
        (limiter.scim_directory(), directory_id.to_string()),
    ] {
        if !tier.check_shared(&state.cache, &key).await {
            return ScimError::too_many(tier.retry_after_secs()).into_response();
        }
    }
    if auth.state == "paused" {
        return ScimError::unavailable(PAUSED_RETRY_SECS, "The directory sync is paused.")
            .into_response();
    }

    if let Err(e) = state.storage.scim().touch_token(auth.token_id).await {
        tracing::warn!(error = %e, "Stamping a SCIM token failed");
    }
    let method = request.method().to_string();
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_string())
        .unwrap_or_default();
    request.extensions_mut().insert(ScimContext {
        directory_id,
        organization_id: auth.organization_id,
        state: auth.state,
    });
    let response = next.run(request).await;

    let status = response.status();
    if status.is_client_error() || status.is_server_error() {
        let info = response.extensions().get::<ScimErrorInfo>().cloned();
        let row = NewRequestError {
            directory_id,
            token_id: Some(auth.token_id),
            method: &method,
            route: &route,
            status: i32::from(status.as_u16()),
            scim_type: info.as_ref().and_then(|i| i.scim_type.as_deref()),
            detail: info.as_ref().map(|i| i.detail),
        };
        if let Err(e) = state.storage.scim().record_request_error(&row).await {
            tracing::warn!(error = %e, "Recording a SCIM request error failed");
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_directory_id_is_the_first_path_segment() {
        let id = Uuid::new_v4();
        assert_eq!(directory_of(&format!("/scim/v2/{id}/Users")), Some(id));
        assert_eq!(directory_of(&format!("/scim/v2/{id}")), Some(id));
        assert_eq!(directory_of("/scim/v2/not-a-uuid/Users"), None);
        assert_eq!(directory_of("/other"), None);
    }

    #[test]
    fn a_bearer_token_has_our_prefix_and_length_and_the_scheme_is_case_insensitive() {
        let tok = format!("{TOKEN_PREFIX}{}", "a".repeat(43));
        let mut h = HeaderMap::new();
        for scheme in ["Bearer", "bearer", "BEARER"] {
            h.insert(
                header::AUTHORIZATION,
                format!("{scheme} {tok}").parse().unwrap(),
            );
            assert_eq!(bearer_token(&h), Some(tok.as_str()));
        }
        h.insert(header::AUTHORIZATION, "Basic abc".parse().unwrap());
        assert_eq!(bearer_token(&h), None);
        h.insert(
            header::AUTHORIZATION,
            format!("Bearer eyJ{}", "a".repeat(46)).parse().unwrap(),
        );
        assert_eq!(bearer_token(&h), None, "a JWT is not a directory token");
        h.insert(
            header::AUTHORIZATION,
            format!("Bearer {tok}x").parse().unwrap(),
        );
        assert_eq!(bearer_token(&h), None);
    }
}
