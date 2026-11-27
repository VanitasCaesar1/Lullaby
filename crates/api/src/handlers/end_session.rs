//! `GET /oauth/end-session`: OpenID Connect RP-Initiated Logout 1.0 (`end_session_endpoint` in
//! discovery; docs/src/guides/web-apps.md, "Signing out").
//!
//! Parameters: `id_token_hint` (an ID token this server issued; its expiry is not checked),
//! `client_id`, `post_logout_redirect_uri`, `state`. What happens:
//!
//! 1. The hosted sign-in's browser session (the `__Host-lullaby_session` cookie) is revoked and
//!    the cookie cleared.
//! 2. The session the `id_token_hint` was issued for (`sid`), if it is the hint's subject's, is
//!    revoked: its refresh token stops working and its access tokens are refused.
//! 3. The browser goes to `post_logout_redirect_uri` (with `state`) only when it is registered
//!    for the client (`post_logout_redirect_uris`, exact; a native client's loopback URI with any
//!    port, as for redirect URIs). The client is the hint's audience or `client_id`; when both
//!    are given they must agree. Otherwise a plain "Signed out" page is shown.
//!
//! A hint that does not verify is ignored (nothing of it is trusted) and no redirect happens.
//! Signing out cannot be refused: the worst a forged request does is sign the browser out.

use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use lullaby_common::audit::{key as audit_key, AuditActor, AuditEvent};
use lullaby_core::JwtService;
use serde::Deserialize;
use uuid::Uuid;

use crate::cookies::SESSION_COOKIE;
use crate::AppState;

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct EndSessionQuery {
    /// An ID token this server issued to the client (its expiry is not checked).
    pub id_token_hint: Option<String>,
    /// The client, when there is no hint (with a hint, it must be the hint's audience).
    pub client_id: Option<String>,
    /// One of the client's `post_logout_redirect_uris`, exactly.
    pub post_logout_redirect_uri: Option<String>,
    /// Returned on the redirect.
    pub state: Option<String>,
}

/// The longest parameter value read.
const MAX_PARAM: usize = 8192;

fn param(v: &Option<String>) -> Option<&str> {
    v.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= MAX_PARAM)
}

/// GET /oauth/end-session
#[utoipa::path(
    get,
    path = "/oauth/end-session",
    tag = "OAuth",
    operation_id = "end_session",
    params(EndSessionQuery),
    responses(
        (status = 303, description = "Signed out; to the registered post_logout_redirect_uri, with state"),
        (status = 200, description = "Signed out; the \"Signed out\" page (no registered redirect asked for)", content_type = "text/html")
    )
)]
pub async fn end_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<EndSessionQuery>,
) -> Response {
    // The hint, when it verifies.
    let hint = param(&q.id_token_hint).and_then(|t| state.jwt_service.verify_id_token_hint(t).ok());
    let client_id = match (hint.as_ref().map(|h| h.aud.as_str()), param(&q.client_id)) {
        (Some(aud), Some(given)) if aud != given => None,
        (Some(aud), _) => Some(aud.to_string()),
        (None, Some(given)) => Some(given.to_string()),
        (None, None) => None,
    };

    // 1. The hosted browser session.
    if let Some(secret) = crate::cookies::cookie_value(&headers, SESSION_COOKIE)
        .filter(|s| !s.is_empty() && s.len() <= 256)
    {
        match state
            .storage
            .sessions()
            .get_by_browser_secret(&JwtService::hash_refresh_token(&secret))
            .await
        {
            Ok(Some(found)) => {
                end(&state, &headers, found.session.id, found.session.user_id).await;
            }
            Ok(None) => {}
            Err(e) => tracing::error!(error = %e, "End session: browser session lookup failed"),
        }
    }

    // 2. The app's session the hint names, if it is the hint's subject's.
    if let Some(h) = &hint {
        let sid = h.sid.as_deref().and_then(|s| Uuid::parse_str(s).ok());
        let sub = Uuid::parse_str(&h.sub).ok();
        if let (Some(sid), Some(sub)) = (sid, sub) {
            match state.storage.sessions().get(sid).await {
                Ok(Some(session)) if session.user_id == sub => {
                    end(&state, &headers, session.id, session.user_id).await;
                }
                Ok(_) => {}
                Err(e) => tracing::error!(error = %e, "End session: session lookup failed"),
            }
        }
    }

    // 3. Where the browser goes.
    let target = match (client_id, param(&q.post_logout_redirect_uri)) {
        (Some(id), Some(uri)) => registered_target(&state, &id, uri).await,
        _ => None,
    };
    let response = match target {
        Some(uri) => {
            let location = match param(&q.state) {
                Some(s) => {
                    let sep = if uri.contains('?') { '&' } else { '?' };
                    format!("{uri}{sep}state={}", urlencoding::encode(s))
                }
                None => uri,
            };
            match HeaderValue::from_str(&location) {
                Ok(v) => {
                    let mut r = StatusCode::SEE_OTHER.into_response();
                    r.headers_mut().insert(header::LOCATION, v);
                    r
                }
                Err(_) => signed_out_page(&state),
            }
        }
        None => signed_out_page(&state),
    };
    let mut response = response;
    if let Ok(v) = HeaderValue::from_str(&crate::cookies::clear_session_cookie()) {
        response.headers_mut().append(header::SET_COOKIE, v);
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// `uri` when it is one of the client's post-logout redirect URIs.
async fn registered_target(state: &AppState, client_id: &str, uri: &str) -> Option<String> {
    let client = state.storage.clients().get(client_id).await.ok()??;
    let class = client.redirect_class();
    client
        .post_logout_redirect_uris
        .iter()
        .any(|r| lullaby_common::redirect_uri::matches(r, uri, class))
        .then(|| uri.to_string())
}

/// Revoke one session and audit the sign-out (once: an already revoked session writes nothing).
async fn end(state: &AppState, headers: &HeaderMap, session_id: Uuid, user_id: Uuid) {
    match state.storage.sessions().revoke_session(session_id).await {
        Ok(true) => {
            let event = AuditEvent::new(audit_key::SESSION_SIGN_OUT)
                .actor(AuditActor::user(user_id))
                .session_id(&session_id.to_string())
                .metadata(serde_json::json!({ "via": "end_session" }));
            super::console_audit::record(state, super::console_audit::with_request(event, headers))
                .await;
            tracing::info!(user_id = %user_id, session_id = %session_id, "Signed out by end-session");
        }
        Ok(false) => {}
        Err(e) => tracing::error!(error = %e, "End session: revoke failed"),
    }
}

/// The plain page shown when no registered redirect was asked for.
fn signed_out_page(state: &AppState) -> Response {
    let brand = crate::branding_runtime::resolve_with(state, &state.brand.deployment(), None, &[]);
    let name = lullaby_common::html::escape(&brand.product_name);
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>Signed out · {name}</title>\
         <style>body{{font-family:system-ui,sans-serif;display:flex;min-height:100vh;margin:0;\
         align-items:center;justify-content:center;background:#f8f6f1;color:#0c1240}}\
         main{{max-width:28rem;padding:2rem;text-align:center}}\
         h1{{font-size:1.5rem;margin:0 0 .5rem}}p{{margin:0;color:#5a6082}}\
         @media (prefers-color-scheme:dark){{body{{background:#070b24;color:#f4eedf}}p{{color:#959bc4}}}}</style>\
         </head><body><main><h1>Signed out</h1>\
         <p>You are signed out of {name}. You can close this window.</p></main></body></html>"
    );
    let mut r = (StatusCode::OK, html).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    r.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    r
}
