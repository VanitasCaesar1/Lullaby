//! A sign-in link for one account, asked for by the backend (`docs/designs/sign-in-tokens.md`).
//!
//! `POST /internal/sign-in-links` (scope `sign_in_links:send`): body
//! `{user_id, client_id?, app_source?}`. Treato ID mails the existing magic link to the
//! account's own verified address and answers `{"sent": true}`. Nothing else comes back: no
//! link, no token, no address. So the backend can start a sign-in for someone, never take one
//! over; only the person's mailbox sees the link.
//!
//! `client_id` and `app_source` ride in the link as they do for the public
//! `POST /magic-link/send` (carried to `verify`, which checks them as it does for any link).
//! Refusals, each with its code: `403 method_disabled`, `409 account_not_active`,
//! `409 no_verified_email`, `404 user_not_found`, `403 client_not_allowed`.
//!
//! The scope is held only by `treato-backend`, and the handler refuses any other machine
//! client even one that holds the scope (an administrator can grant a scope to a client; this
//! one stays the backend's). Audited as `User.SignInLink.Sent` with the client as actor and the
//! user as target: no address. Behind `service_middleware` and the strict rate limit.

use axum::{
    extract::{rejection::JsonRejection, State},
    http::StatusCode,
    Extension, Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use treato_common::audit::{key, AuditActor, AuditEvent, AuditTarget};
use uuid::Uuid;

use crate::error::ApiError;
use crate::middleware::{ServiceClient, BACKEND_CLIENT_ID};
use crate::AppState;

/// Longest `client_id` or `app_source` accepted.
const MAX_FIELD_LEN: usize = 128;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignInLinkRequest {
    user_id: Uuid,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    app_source: Option<String>,
}

fn invalid(message: &'static str) -> ApiError {
    ApiError::coded(StatusCode::BAD_REQUEST, "invalid_request", message)
}

/// A field that rides in the link: absent, or 1 to 128 characters.
fn checked(value: Option<String>, what: &'static str) -> Result<Option<String>, ApiError> {
    match value {
        Some(v) if v.is_empty() || v.chars().count() > MAX_FIELD_LEN => Err(invalid(what)),
        other => Ok(other),
    }
}

/// POST /internal/sign-in-links
pub async fn send_sign_in_link(
    State(state): State<AppState>,
    Extension(client): Extension<ServiceClient>,
    body: Result<Json<SignInLinkRequest>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    if client.0 != BACKEND_CLIENT_ID {
        tracing::warn!(client_id = %client.0, "Sign-in link refused for a client other than the backend");
        return Err(ApiError::coded(
            StatusCode::FORBIDDEN,
            "client_not_allowed",
            "Only the backend may send sign-in links",
        ));
    }
    let Json(req) = body.map_err(|_| invalid("invalid body"))?;
    if req.user_id.is_nil() {
        return Err(invalid("user_id must be a UUID"));
    }
    let client_id = checked(req.client_id, "client_id must be 1 to 128 characters")?;
    let app_source = checked(req.app_source, "app_source must be 1 to 128 characters")?;

    let user = state
        .storage
        .users()
        .get(req.user_id)
        .await?
        .ok_or_else(|| ApiError::coded(StatusCode::NOT_FOUND, "user_not_found", "No such user"))?;
    super::magic_link::send_sign_in_link(&state, &user, client_id, app_source).await?;

    let event = AuditEvent::new(key::USER_SIGN_IN_LINK_SENT)
        .actor(AuditActor::client(&client.0))
        .target(AuditTarget::new("user", user.id))
        .user_id(user.id)
        .metadata(json!({"by": "backend"}));
    // The mail is out; a lost audit write must not turn it into an error the caller retries.
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(error = %e, client_id = %client.0, user_id = %user.id, "Failed to write User.SignInLink.Sent audit event");
    }
    tracing::info!(client_id = %client.0, user_id = %user.id, "Sign-in link sent");
    Ok(Json(json!({"sent": true})))
}
