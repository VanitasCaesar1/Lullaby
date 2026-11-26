//! The setup-link portal (enterprise SSO phase D): what an organization's IT contact reaches with an
//! emailed link and no Lullaby account. This file is the front door (D5): `POST /setup/open` sends
//! a code to the link's contact, `POST /setup/verify` turns the code into a portal session (the
//! `__Host-lullaby_setup` cookie), and the session routes read `SetupContext`, which
//! [`setup_middleware`](crate::middleware::setup_middleware) puts there on every request.
//!
//! The rules, with the design's reasons (`docs/designs/enterprise-sso-phase-d.md`, D.2):
//!
//! - **The token is the first factor, the mailbox the second.** Before the code verifies the
//!   answers carry only a masked address: not the organization, the intents or the expiry.
//! - **Unknown, revoked and expired tokens answer alike** (`410 setup_link_unavailable`).
//! - **The code is bound to its link** in the cache (`setup_otp:open:<link id>`), because the
//!   email-code service ties a code to an address and purpose only: two links that name one
//!   contact must not open each other, and an older code must not stay valid beside a newer one.
//! - **Only a wrong code counts** against the link. An expired, unknown, burned or foreign code,
//!   and the loser of two simultaneous correct verifies, count nothing: counting them would let
//!   the real contact's own retry lock the link.
//! - **A lock refuses only `/setup/open` and `/setup/verify`.** It never ends a live session and
//!   never revokes the link.
//! - **Everything fails closed**: a cache that cannot be read is a `503`.
//!
//! Nothing here logs or audits an address, a token or a code; audit rows name the link.

use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::{DateTime, Utc};
use lullaby_common::audit::{key as audit_key, AuditEvent, AuditTarget};
use lullaby_common::{Organization, VerificationMethod};
use lullaby_core::{email_otp::OTP_STORAGE_UNAVAILABLE, EmailOtpPurpose, JwtService};
use lullaby_storage::setup_links::SetupLink;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::security_alert::{Alert, AlertKind, Scope};
use super::setup_limits as limits;
use super::sso::FetchBudget;
use super::sso_draft::{draft_body, precondition, with_etag, Actor, IfMatch};
use super::sso_test::TestTarget;
use crate::error::ApiError;
use crate::AppState;

/// Seconds a fresh code keeps a session fresh.
const FRESH_SECS: i64 = 300;
/// A code is six digits; anything much longer is not one and is refused unread.
const MAX_CODE_LEN: usize = 16;

/// What `setup_middleware` knows about the portal session of a request.
#[derive(Debug, Clone)]
pub struct SetupContext {
    pub link_id: Uuid,
    pub org_id: Uuid,
    pub session_id: Uuid,
    pub intents: Vec<String>,
    /// A fresh code was verified in the last five minutes.
    pub fresh: bool,
}

impl SetupContext {
    /// The actor of a core this session calls.
    pub fn actor(&self) -> Actor {
        Actor::SetupLink(self.link_id)
    }
}

/// The intent a portal path needs, or `None` when any intent will do.
pub fn required_intent(path: &str) -> Option<&'static str> {
    let rest = path.strip_prefix("/setup/")?;
    let first = rest.split('/').next().unwrap_or_default();
    match first {
        "domains" => Some("domain"),
        "sso" => Some("sso"),
        "scim" => Some("scim"),
        _ => None,
    }
}

pub(crate) fn link_unavailable() -> ApiError {
    ApiError::coded(
        StatusCode::GONE,
        "setup_link_unavailable",
        "This setup link is no longer available",
    )
}

fn invalid_code() -> ApiError {
    ApiError::coded(
        StatusCode::UNAUTHORIZED,
        "setup_code_invalid",
        "That code is not right",
    )
}

fn fresh_locked() -> ApiError {
    ApiError::coded(
        StatusCode::TOO_MANY_REQUESTS,
        "setup_fresh_locked",
        "Too many wrong codes. Try again in an hour",
    )
}

fn mail_unavailable() -> ApiError {
    ApiError::coded(
        StatusCode::SERVICE_UNAVAILABLE,
        "setup_mail_unavailable",
        "The code could not be sent. Try again later",
    )
}

/// `429 setup_link_locked`, with `Retry-After` the seconds the lock has left.
fn locked_response(link: &SetupLink) -> Response {
    let secs = link
        .locked_until
        .map(|until| (until - Utc::now()).num_seconds().max(1))
        .unwrap_or(60);
    let mut response = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({
            "error": "setup_link_locked",
            "message": "Too many wrong codes. This link is locked for a while",
        })),
    )
        .into_response();
    if let Ok(value) = HeaderValue::from_str(&secs.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

/// An audit event whose actor is the link, never a name. The request's address and agent come
/// from `headers` (the two public routes have no middleware that scopes them).
async fn record(
    state: &AppState,
    headers: &HeaderMap,
    link: &SetupLink,
    key: &str,
    metadata: Value,
) {
    let event = AuditEvent::new(key)
        .actor(Actor::SetupLink(link.id).audit())
        .target(AuditTarget::new("organization", link.organization_id))
        .org(link.organization_id)
        .metadata(metadata);
    let event = super::console_audit::with_request(event, headers);
    super::consents::record_event(state, event).await;
}

pub(super) fn with_no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The live link a token names, or `410` (unknown, revoked, expired and an address already
/// scrubbed all answer alike).
async fn live_link(state: &AppState, token: &str) -> Result<(SetupLink, String), ApiError> {
    let hash = JwtService::hash_refresh_token(token);
    let link = state
        .storage
        .setup_links()
        .find_by_hash(&hash)
        .await?
        .filter(|l| l.is_live(Utc::now()))
        .ok_or_else(link_unavailable)?;
    let contact = link.contact_email.clone().ok_or_else(link_unavailable)?;
    Ok((link, contact))
}

fn client_ip(headers: &HeaderMap) -> String {
    crate::client_ip::from_headers(headers)
}

async fn require_cache(state: &AppState) -> Result<(), ApiError> {
    if state.cache.is_available().await {
        Ok(())
    } else {
        Err(limits::cache_unavailable())
    }
}

fn parse_request_id(raw: &str) -> Option<Uuid> {
    Uuid::parse_str(raw.trim()).ok()
}

/// True when `request_id` is the newest code request bound at `key`.
async fn is_bound(state: &AppState, key: &str, request_id: Uuid) -> Result<bool, ApiError> {
    let bound = state.cache.get(key).await.map_err(|e| {
        tracing::error!(error = %e, "Setup code binding unavailable");
        limits::cache_unavailable()
    })?;
    Ok(bound.as_deref() == Some(request_id.to_string().as_str()))
}

/// Send a code to `contact` and bind it at `key`. The newest request id replaces the last.
async fn send_bound_code(state: &AppState, contact: &str, key: &str) -> Result<Uuid, ApiError> {
    let request_id = state
        .email_otp_service
        .send_otp(contact, None, EmailOtpPurpose::SetupLink)
        .await
        .map_err(|e| {
            if e == OTP_STORAGE_UNAVAILABLE {
                limits::cache_unavailable()
            } else {
                tracing::warn!("Setup code could not be sent");
                mail_unavailable()
            }
        })?;
    let stored = state
        .cache
        .set(
            key,
            &request_id.to_string(),
            state.config.sms.otp_expiry_secs,
        )
        .await;
    if !matches!(stored, Ok(true)) {
        tracing::error!("Setup code binding could not be stored");
        return Err(limits::cache_unavailable());
    }
    Ok(request_id)
}

/// What checking a code said, for the two routes that check one.
enum Checked {
    Right,
    Wrong,
    /// Counted nowhere: an expired, unknown, burned or mismatched code.
    Refused,
}

async fn check_code(
    state: &AppState,
    request_id: Uuid,
    contact: &str,
    code: &str,
) -> Result<Checked, ApiError> {
    if code.is_empty() || code.len() > MAX_CODE_LEN {
        return Ok(Checked::Refused);
    }
    match state
        .email_otp_service
        .verify_otp(
            &request_id.to_string(),
            contact,
            code.trim(),
            EmailOtpPurpose::SetupLink,
        )
        .await
    {
        Ok(true) => Ok(Checked::Right),
        Ok(false) => Ok(Checked::Wrong),
        // The cache failed, or this was the loser of two simultaneous correct verifies (the code
        // was already consumed): a `503`, counted nowhere.
        Err(e) if e == OTP_STORAGE_UNAVAILABLE => Err(limits::cache_unavailable()),
        Err(_) => Ok(Checked::Refused),
    }
}

// ============================================================================
// POST /setup/open
// ============================================================================

#[derive(Deserialize)]
pub struct OpenRequest {
    token: String,
}

/// `POST /setup/open {token}`: send a code to the link's contact. Answers only the request id and
/// a masked address.
pub async fn setup_open(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<OpenRequest>,
) -> Result<Response, ApiError> {
    limits::client_budget(&state, &client_ip(&headers)).await?;
    let (link, contact) = live_link(&state, req.token.trim()).await?;
    if link.is_locked(Utc::now()) {
        return Ok(with_no_store(locked_response(&link)));
    }
    require_cache(&state).await?;
    limits::send_budget(&state, link.id).await?;
    let request_id = send_bound_code(&state, &contact, &limits::open_key(link.id)).await?;
    record(
        &state,
        &headers,
        &link,
        audit_key::ORGANIZATION_SETUP_LINK_OPENED,
        json!({}),
    )
    .await;
    Ok(with_no_store(
        Json(json!({
            "request_id": request_id,
            "contact_masked": super::sso::mask_email(&contact),
        }))
        .into_response(),
    ))
}

// ============================================================================
// POST /setup/verify
// ============================================================================

#[derive(Deserialize)]
pub struct VerifyRequest {
    token: String,
    request_id: String,
    code: String,
}

/// `POST /setup/verify {token, request_id, code}`: a right code starts a portal session.
pub async fn setup_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<VerifyRequest>,
) -> Result<Response, ApiError> {
    limits::client_budget(&state, &client_ip(&headers)).await?;
    let (link, contact) = live_link(&state, req.token.trim()).await?;
    // A locked link is refused before any guess is made.
    if link.is_locked(Utc::now()) {
        return Ok(with_no_store(locked_response(&link)));
    }
    require_cache(&state).await?;
    // A code that is not the link's newest answers like a wrong one, and counts nothing.
    let Some(request_id) = parse_request_id(&req.request_id) else {
        return Err(invalid_code());
    };
    if !is_bound(&state, &limits::open_key(link.id), request_id).await? {
        return Err(invalid_code());
    }
    if req.code.is_empty() || req.code.len() > MAX_CODE_LEN {
        return Err(invalid_code());
    }
    let store = state.storage.setup_links();
    // Count the guess before it is checked: guesses in flight when the lock lands cannot all be
    // checked, so none of them can open a session past the cap.
    if !store.count_guess(link.id).await? {
        return Ok(with_no_store(locked_response(
            &reread(&state, &link).await?,
        )));
    }
    match check_code(&state, request_id, &contact, &req.code).await {
        Ok(Checked::Right) => start_session(&state, &headers, &link).await,
        Ok(Checked::Wrong) => wrong_code(&state, &headers, &link).await,
        // Not a wrong code (spent, expired, or the cache failed): it counts nothing.
        Ok(Checked::Refused) => {
            store.refund_guess(link.id).await?;
            Err(invalid_code())
        }
        Err(e) => {
            let _ = store.refund_guess(link.id).await;
            Err(e)
        }
    }
}

/// The link as it stands now (or as it was, if it is gone).
async fn reread(state: &AppState, link: &SetupLink) -> Result<SetupLink, ApiError> {
    Ok(state
        .storage
        .setup_links()
        .get(link.id)
        .await?
        .unwrap_or_else(|| link.clone()))
}

/// A wrong code, already counted: lock the link when the guesses are used up.
async fn wrong_code(
    state: &AppState,
    headers: &HeaderMap,
    link: &SetupLink,
) -> Result<Response, ApiError> {
    let started = state.storage.setup_links().lock_if_spent(link.id).await?;
    // At most one `CodeFailed` event a minute per link.
    let first = state
        .cache
        .set_if_absent(&format!("setup_code_failed:{}", link.id), "1", 60)
        .await
        .unwrap_or(false);
    if first {
        record(
            state,
            headers,
            link,
            audit_key::ORGANIZATION_SETUP_LINK_CODE_FAILED,
            json!({}),
        )
        .await;
    }
    if started.is_some() {
        // Exactly one caller starts the lock, so the alert goes out once.
        raise_locked(state, headers, link).await;
        return Ok(with_no_store(locked_response(&reread(state, link).await?)));
    }
    Err(invalid_code())
}

async fn raise_locked(state: &AppState, headers: &HeaderMap, link: &SetupLink) {
    let org = match state
        .storage
        .organizations()
        .get_organization(link.organization_id)
        .await
    {
        Ok(Some(org)) => org,
        _ => {
            tracing::error!(link_id = %link.id, "A setup link locked and its organization could not be read");
            return;
        }
    };
    super::security_alert::raise(
        state,
        headers,
        Alert {
            kind: AlertKind::SetupLinkLocked,
            scope: Scope::Org(&org),
            user_id: Some(link.issued_by),
            method: None,
            email: true,
            extra: None,
            actor: Some(Actor::SetupLink(link.id).audit()),
        },
    )
    .await;
}

/// The summary a verified session gets (and `GET /setup/state` repeats): the organization's name
/// appears here for the first time.
fn org_summary(org: &Organization) -> Value {
    json!({
        "name": org.name,
        "slug": org.slug,
        "kind": org.kind,
    })
}

async fn start_session(
    state: &AppState,
    headers: &HeaderMap,
    link: &SetupLink,
) -> Result<Response, ApiError> {
    let store = state.storage.setup_links();
    store.record_success(link.id).await?;
    // Best effort: the code is already consumed; the binding only goes with it.
    let _ = state.cache.delete(&limits::open_key(link.id)).await;
    let secret = super::coded_error::opaque("");
    let session = store
        .create_session(link.id, &JwtService::hash_refresh_token(&secret))
        .await?;
    let org = state
        .storage
        .organizations()
        .get_organization(link.organization_id)
        .await?
        .ok_or_else(link_unavailable)?;
    record(
        state,
        headers,
        link,
        audit_key::ORGANIZATION_SETUP_LINK_VERIFIED,
        json!({}),
    )
    .await;
    let max_age = (session.expires_at - Utc::now()).num_seconds();
    let response = Json(json!({
        "org": org_summary(&org),
        "intents": link.intents,
        "expires_at": link.expires_at,
    }))
    .into_response();
    let response =
        crate::cookies::with_cookie(response, &crate::cookies::setup_cookie(&secret, max_age))?;
    Ok(with_no_store(response))
}

// ============================================================================
// The session routes (behind `setup_middleware`)
// ============================================================================

/// `GET /setup/state`: the portal's summary of the link (the steps' own data arrive with them).
pub async fn setup_state(
    State(state): State<AppState>,
    Extension(ctx): Extension<SetupContext>,
) -> Result<Response, ApiError> {
    let link = state
        .storage
        .setup_links()
        .get(ctx.link_id)
        .await?
        .ok_or_else(link_unavailable)?;
    let org = state
        .storage
        .organizations()
        .get_organization(ctx.org_id)
        .await?
        .ok_or_else(link_unavailable)?;
    let mut body = json!({
        "org": org_summary(&org),
        "intents": ctx.intents,
        "expires_at": link.expires_at,
        "fresh": ctx.fresh,
    });
    if ctx.intents.iter().any(|i| i == "domain") {
        body["domains"] = domains_body(&state, &ctx).await?;
    }
    if ctx.intents.iter().any(|i| i == "sso") {
        body["sso"] = sso_body(&state, &ctx, &org).await?;
    }
    if ctx.intents.iter().any(|i| i == "scim") {
        body["scim"] = super::setup_scim::scim_body(&state, &ctx).await?;
    }
    Ok(with_no_store(Json(body).into_response()))
}

/// `DELETE /setup/session`: sign out. The link stays as it is.
pub async fn setup_logout(
    State(state): State<AppState>,
    Extension(ctx): Extension<SetupContext>,
) -> Result<Response, ApiError> {
    state
        .storage
        .setup_links()
        .delete_session(ctx.session_id)
        .await?;
    let response = crate::cookies::with_cookie(
        StatusCode::NO_CONTENT.into_response(),
        &crate::cookies::clear_setup_cookie(),
    )?;
    Ok(with_no_store(response))
}

/// `POST /setup/fresh-code`: send a new code to the contact, bound to this link **and this
/// session** (asking again supersedes it; a code from `/setup/open` is never one).
pub async fn setup_fresh_code(
    State(state): State<AppState>,
    Extension(ctx): Extension<SetupContext>,
) -> Result<Response, ApiError> {
    if limits::fresh_locked(&state, ctx.link_id).await? {
        return Err(fresh_locked());
    }
    let link = state
        .storage
        .setup_links()
        .get(ctx.link_id)
        .await?
        .filter(|l| l.is_live(Utc::now()))
        .ok_or_else(link_unavailable)?;
    let contact = link.contact_email.clone().ok_or_else(link_unavailable)?;
    limits::send_budget(&state, link.id).await?;
    let request_id = send_bound_code(&state, &contact, &limits::fresh_key(ctx.session_id)).await?;
    Ok(with_no_store(
        Json(json!({
            "request_id": request_id,
            "contact_masked": super::sso::mask_email(&contact),
        }))
        .into_response(),
    ))
}

#[derive(Deserialize)]
pub struct FreshVerifyRequest {
    request_id: String,
    code: String,
}

/// `POST /setup/fresh-code/verify {request_id, code}`: a right code makes the session fresh for
/// five minutes. A wrong one never touches the link's lock counters (a session holder must not be
/// able to lock the link for everyone); it counts toward ten an hour of its own.
pub async fn setup_fresh_verify(
    State(state): State<AppState>,
    Extension(ctx): Extension<SetupContext>,
    Json(req): Json<FreshVerifyRequest>,
) -> Result<Response, ApiError> {
    if limits::fresh_locked(&state, ctx.link_id).await? {
        return Err(fresh_locked());
    }
    let Some(request_id) = parse_request_id(&req.request_id) else {
        return Err(invalid_code());
    };
    if !is_bound(&state, &limits::fresh_key(ctx.session_id), request_id).await? {
        return Err(invalid_code());
    }
    let link = state
        .storage
        .setup_links()
        .get(ctx.link_id)
        .await?
        .ok_or_else(link_unavailable)?;
    let contact = link.contact_email.clone().ok_or_else(link_unavailable)?;
    match check_code(&state, request_id, &contact, &req.code).await? {
        Checked::Refused => Err(invalid_code()),
        Checked::Wrong => {
            if limits::record_fresh_failure(&state, ctx.link_id).await? {
                Err(fresh_locked())
            } else {
                Err(invalid_code())
            }
        }
        Checked::Right => {
            let _ = state.cache.delete(&limits::fresh_key(ctx.session_id)).await;
            let until: Option<DateTime<Utc>> = state
                .storage
                .setup_links()
                .set_fresh(ctx.session_id, FRESH_SECS)
                .await?;
            Ok(with_no_store(
                Json(json!({ "fresh_until": until })).into_response(),
            ))
        }
    }
}

// ============================================================================
// The domain step (D6, intent `domain`)
// ============================================================================

/// The organization's domain rows as the portal shows them: name, whether verified and whether an
/// owner approved it, and, **only for an unverified row**, the token and the instructions to prove
/// control (a verified row has no use for them, and the portal's holder is an outsider).
async fn domains_body(state: &AppState, ctx: &SetupContext) -> Result<Value, ApiError> {
    let orgs = state.storage.organizations();
    let rows = orgs.list_domain_rows(ctx.org_id).await?;
    let links = orgs.domain_links(ctx.org_id).await?;
    let cname_zone = state.config.domain_verification.zone();
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            let v = row.verification;
            let mut item = json!({
                "id": v.id,
                "domain": v.domain,
                "verification_method": v.verification_method,
                "verified": v.verified,
                "approved": v.verified && row.approval.approved_at.is_some(),
                // Only a row this link added, and only while unverified, can be removed here.
                "removable": !v.verified && links.get(&v.id) == Some(&ctx.link_id),
            });
            if !v.verified {
                item["verification_token"] = json!(v.verification_token);
                item["instructions"] = json!(lullaby_core::domain_verification::instructions(
                    &v.verification_method,
                    &v.domain,
                    &v.verification_token,
                    cname_zone.as_deref(),
                ));
            }
            item
        })
        .collect();
    Ok(Value::Array(rows))
}

#[derive(Deserialize)]
pub struct AddDomainRequest {
    domain: String,
    verification_method: Option<VerificationMethod>,
}

/// `POST /setup/domains {domain, verification_method}`: add a domain, unverified. At most ten per
/// link. Goes through the same core as the console's route, audited as the link.
pub async fn setup_add_domain(
    State(state): State<AppState>,
    Extension(ctx): Extension<SetupContext>,
    Json(req): Json<AddDomainRequest>,
) -> Result<Response, ApiError> {
    let row = super::sso::add_domain_core(
        &state,
        ctx.actor(),
        ctx.org_id,
        &req.domain,
        req.verification_method,
    )
    .await?;
    Ok(with_no_store(Json(row).into_response()))
}

/// `POST /setup/domains/:domain_id/verify`: one probe per row per 30 seconds.
pub async fn setup_verify_domain(
    State(state): State<AppState>,
    Extension(ctx): Extension<SetupContext>,
    Path(domain_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let body = super::sso::verify_domain_core(&state, ctx.actor(), ctx.org_id, domain_id).await?;
    Ok(with_no_store(body.into_response()))
}

/// `DELETE /setup/domains/:domain_id`: only a row this link added that is still unverified. A row
/// of the organization that is anything else is `409 domain_not_removable`; no such row, `404`.
pub async fn setup_delete_domain(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(ctx): Extension<SetupContext>,
    Path(domain_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let orgs = state.storage.organizations();
    let exists = orgs
        .list_domain_rows(ctx.org_id)
        .await?
        .iter()
        .any(|r| r.verification.id == domain_id);
    if !exists {
        return Err(ApiError::not_found(
            "domain_verification_not_found",
            "Domain verification not found",
        ));
    }
    let mut tx = state.storage.begin().await?;
    let removed = orgs
        .delete_unverified_domain_in(&mut tx, ctx.org_id, domain_id, ctx.link_id)
        .await?;
    let Some(domain) = removed else {
        return Err(ApiError::coded(
            StatusCode::CONFLICT,
            "domain_not_removable",
            "Only an unverified domain that this link added can be removed",
        ));
    };
    tx.commit().await.map_err(ApiError::internal_from)?;
    let event = AuditEvent::new(audit_key::ORGANIZATION_DOMAIN_REMOVED)
        .actor(ctx.actor().audit())
        .target(AuditTarget::new("organization", ctx.org_id))
        .org(ctx.org_id)
        .metadata(json!({ "domain": domain, "approved": false }));
    // The middleware scoped the request; `headers` is the fallback for a test calling directly.
    let event = super::console_audit::with_request(event, &headers);
    super::consents::record_event(&state, event).await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ============================================================================
// The connection step (D7, intent `sso`)
// ============================================================================

/// Where the browser lands after a test sign-in: a page of the portal, with `#test=<id>`.
const TEST_RETURN_TO: &str = "/org-setup/test";
/// Results the portal lists.
const TEST_LIST_LIMIT: i64 = 10;

async fn load_org(state: &AppState, org_id: Uuid) -> Result<Organization, ApiError> {
    state
        .storage
        .organizations()
        .get_organization(org_id)
        .await?
        .ok_or_else(link_unavailable)
}

/// A test result as the contact sees it: the status, the reason it failed, the masked address, the
/// names of the attributes the IdP sent and whether it said more than one factor was used. **Not
/// the verdict** (`would_sign_in` and the rest), which tells whether an account exists for the
/// asserting address: an outsider does not learn that.
fn reduced_result(r: &lullaby_storage::SsoTestResult) -> Value {
    json!({
        "id": r.id,
        "status": r.status,
        "reason": r.reason,
        "email": r.result.get("email"),
        "attributes": r.result.get("attributes").cloned().unwrap_or_else(|| json!([])),
        // Whether the IdP encrypted the assertion, and the cipher it used or that was refused
        // (a name only): what the IT contact needs to fix a failed test.
        "encrypted": r.result.get("encrypted"),
        "encryption_algorithm": r.result.get("encryption_algorithm"),
        "idp_mfa": r.idp_mfa,
        "created_at": r.created_at,
    })
}

async fn sso_body(
    state: &AppState,
    ctx: &SetupContext,
    org: &Organization,
) -> Result<Value, ApiError> {
    let base = super::sso::base_url(state);
    let live = org
        .sso_config
        .as_ref()
        .map(|config| super::sso_draft::config_body(state, org, config));
    let draft = match state.storage.sso_drafts().get(org.id).await? {
        Some(draft) => {
            let tested = state
                .storage
                .sso_tests()
                .last_verified_at(org.id, draft.version)
                .await?
                .map(|at| json!({ "at": at }));
            Some(draft_body(state, org, &draft, tested))
        }
        None => None,
    };
    let tests: Vec<Value> = state
        .storage
        .sso_tests()
        .list_for_link(org.id, ctx.link_id, TEST_LIST_LIMIT)
        .await?
        .iter()
        .map(reduced_result)
        .collect();
    Ok(json!({
        // What the IdP's administrator is told to enter: the service provider's side.
        "sp": {
            "saml_entity_id": lullaby_core::saml::sp_entity_id(base, &org.slug),
            "saml_acs_url": lullaby_core::saml::sp_acs_url(base, &org.slug),
            "saml_metadata_url": format!("{base}/sso/saml/{}/metadata", org.slug),
            "oidc_callback_url": super::sso_oidc::callback_url(state, org),
            // The SP key's public side (fingerprint, expiry) or why there is none; the wizard
            // calls `POST /setup/sso/saml/prepare` when it says `none`.
            "saml_sp_key": super::sso_saml::sp_key_json(state, org.id).await,
        },
        "live": live,
        "draft": draft,
        "tests": tests,
    }))
}

/// `POST /setup/sso/saml` (`If-Match`: none for the first write, the draft's version after): save
/// the settings as the organization's draft. A metadata URL is fetched under the link's budget.
pub async fn setup_configure_saml(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(ctx): Extension<SetupContext>,
    Json(req): Json<super::sso_saml::ConfigureSamlRequest>,
) -> Result<Response, ApiError> {
    let org = load_org(&state, ctx.org_id).await?;
    super::sso_saml::configure_saml_core(
        &state,
        ctx.actor(),
        &org,
        IfMatch::from_headers(&headers),
        &req,
        FetchBudget::Link(ctx.link_id),
    )
    .await
    .map(with_no_store)
}

/// `POST /setup/sso/saml/refresh-metadata`: fetch the stored metadata URL again into the draft.
pub async fn setup_refresh_saml(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(ctx): Extension<SetupContext>,
) -> Result<Response, ApiError> {
    let org = load_org(&state, ctx.org_id).await?;
    super::sso_saml::refresh_saml_metadata_core(
        &state,
        ctx.actor(),
        &org,
        IfMatch::from_headers(&headers),
        FetchBudget::Link(ctx.link_id),
    )
    .await
    .map(with_no_store)
}

/// `POST /setup/sso/saml/prepare`: make sure the organization has its SAML service-provider key,
/// so the metadata the IT contact imports carries the certificate. The route a setup-link holder
/// can reach in place of `POST /organizations/:org_id/sso/saml/prepare`, which needs a Lullaby
/// session. Idempotent; the key is created for the link's organization only and its creator is
/// recorded as none (a link id is never written to a user column).
pub async fn setup_prepare_saml(
    State(state): State<AppState>,
    Extension(ctx): Extension<SetupContext>,
) -> Result<Response, ApiError> {
    let org = load_org(&state, ctx.org_id).await?;
    super::sso_saml::prepare_saml_core(&state, ctx.actor(), &org)
        .await
        .map(with_no_store)
}

/// `POST /setup/sso/oidc`: save the OIDC settings as the draft (discovery is fetched under the
/// link's budget).
pub async fn setup_configure_oidc(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(ctx): Extension<SetupContext>,
    Json(req): Json<super::sso_oidc::ConfigureOidcRequest>,
) -> Result<Response, ApiError> {
    let org = load_org(&state, ctx.org_id).await?;
    let res = super::sso_oidc::configure_oidc_core(
        &state,
        ctx.actor(),
        &org,
        req,
        IfMatch::from_headers(&headers),
        false,
        FetchBudget::Link(ctx.link_id),
    )
    .await?;
    let version = res.0["draft"]["version"].as_i64().unwrap_or_default();
    Ok(with_no_store(with_etag(res.into_response(), version)))
}

/// `POST /setup/sso/oidc/refresh`: fetch the discovery document and keys again (stores nothing).
pub async fn setup_refresh_oidc(
    State(state): State<AppState>,
    Extension(ctx): Extension<SetupContext>,
) -> Result<Response, ApiError> {
    let org = load_org(&state, ctx.org_id).await?;
    let body = super::sso_oidc::refresh_oidc_discovery_core(
        &state,
        ctx.actor(),
        &org,
        FetchBudget::Link(ctx.link_id),
    )
    .await?;
    Ok(with_no_store(body.into_response()))
}

#[derive(Deserialize, Default)]
pub struct StartTestRequest {
    /// Only `draft` is allowed; `live` is refused (a link never tests what is live).
    target: Option<String>,
}

/// `POST /setup/sso/tests {}`: start a test sign-in of the **draft**, `200 {redirect}` to the IdP.
/// The link's own budget (10 an hour) applies, not the organization's; so does the per-address one.
pub async fn setup_start_test(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(ctx): Extension<SetupContext>,
    Json(req): Json<StartTestRequest>,
) -> Result<Response, ApiError> {
    let target = match req.target.as_deref() {
        None => TestTarget::Draft,
        Some(label) => TestTarget::parse(label).ok_or_else(|| {
            ApiError::coded(
                StatusCode::BAD_REQUEST,
                "invalid_test_target",
                "target must be draft",
            )
        })?,
    };
    // The budgets of a test start fall back to this process's memory without a cache; a link's
    // must not, so a cache that cannot be reached refuses.
    require_cache(&state).await?;
    let org = load_org(&state, ctx.org_id).await?;
    super::sso_test::run_test(
        &state,
        &headers,
        org,
        ctx.actor(),
        target,
        TEST_RETURN_TO.to_string(),
    )
    .await
    .map(with_no_store)
}

/// `GET /setup/sso/tests`: the results this link started, without the sign-in verdict.
pub async fn setup_list_tests(
    State(state): State<AppState>,
    Extension(ctx): Extension<SetupContext>,
) -> Result<Response, ApiError> {
    let results: Vec<Value> = state
        .storage
        .sso_tests()
        .list_for_link(ctx.org_id, ctx.link_id, TEST_LIST_LIMIT)
        .await?
        .iter()
        .map(reduced_result)
        .collect();
    Ok(with_no_store(
        Json(json!({ "results": results })).into_response(),
    ))
}

/// The draft's version a write names in `If-Match`, or the precondition's error (`404` with no
/// draft: there is nothing to submit or discard).
async fn named_draft_version(
    state: &AppState,
    org_id: Uuid,
    headers: &HeaderMap,
) -> Result<i64, ApiError> {
    let current = state
        .storage
        .sso_drafts()
        .get(org_id)
        .await?
        .map(|d| d.version);
    match precondition(current, IfMatch::from_headers(headers))? {
        Some(version) => Ok(version),
        None => Err(super::sso_draft::draft_not_found()),
    }
}

/// Seconds between two owner mails for one link's submits.
const SUBMIT_MAIL_WINDOW_SECS: u64 = 600;

/// `POST /setup/sso/draft/submit` (`If-Match`): freeze the draft for the owners. The owners are
/// mailed at most once per ten minutes per link; inside the window the submit still succeeds and
/// answers `owners_mailed: false`.
pub async fn setup_submit_draft(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(ctx): Extension<SetupContext>,
) -> Result<Response, ApiError> {
    let org = load_org(&state, ctx.org_id).await?;
    let expected = named_draft_version(&state, org.id, &headers).await?;
    let (draft, mail) = super::sso_draft::submit(
        &state,
        &org,
        ctx.actor(),
        expected,
        super::sso_draft::OwnerMail::OncePer {
            key: format!("setup_submit_mail:{}", ctx.link_id),
            secs: SUBMIT_MAIL_WINDOW_SECS,
        },
    )
    .await?;
    let body = json!({
        "version": draft.version,
        "status": draft.status.as_str(),
        "owners_mailed": mail,
    });
    Ok(with_no_store(with_etag(
        Json(body).into_response(),
        draft.version,
    )))
}

/// `DELETE /setup/sso/draft` (`If-Match`): discard an **editing** draft; a submitted one is the
/// owners' (`409 draft_not_editing`).
pub async fn setup_discard_draft(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(ctx): Extension<SetupContext>,
) -> Result<Response, ApiError> {
    let expected = named_draft_version(&state, ctx.org_id, &headers).await?;
    super::sso_draft::discard(&state, ctx.org_id, ctx.actor(), expected).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

// ============================================================================
// Finishing (D9)
// ============================================================================

/// `POST /setup/complete`: the contact is done. Revokes the link (`completed`), ends every
/// session, tells the owners what was done (counts and words, never a secret) and clears the
/// cookie. Records **only** `Organization.SetupLink.Completed`, not a `Revoked` beside it: the
/// owners would get two alerts for one action.
pub async fn setup_complete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(ctx): Extension<SetupContext>,
) -> Result<Response, ApiError> {
    let store = state.storage.setup_links();
    // Completing takes the link's row, which a token's mint also holds, so it waits for a mint in
    // flight and refuses new ones. The summary is read after it, so it counts every token the link
    // made (the link's rows are keyed by its id and are the same after it is completed).
    let link = store
        .complete(ctx.link_id)
        .await?
        .ok_or_else(link_unavailable)?;
    let progress = super::setup_link::progress_of(&state, &link).await?;
    let org = load_org(&state, ctx.org_id).await?;
    // The one event of a completion, through the alert path (no mail from it: the owners get the
    // summary below).
    super::security_alert::raise(
        &state,
        &headers,
        Alert {
            kind: AlertKind::SetupLinkCompleted,
            scope: Scope::Org(&org),
            user_id: None,
            method: None,
            email: false,
            extra: Some(json!({
                "revoked_reason": "completed",
                "domains_verified": progress["domains"]["verified"],
                "connection": progress["connection"],
                "directory_tokens": progress["directory"]["tokens"],
            })),
            actor: Some(Actor::SetupLink(link.id).audit()),
        },
    )
    .await;
    let (state2, org2, progress2) = (state.clone(), org.clone(), progress.clone());
    tokio::spawn(async move {
        mail_completion_summary(&state2, &org2, &progress2).await;
    });
    let response = crate::cookies::with_cookie(
        Json(json!({ "completed": true, "summary": progress })).into_response(),
        &crate::cookies::clear_setup_cookie(),
    )?;
    Ok(with_no_store(response))
}

/// The summary mail to every owner: what the contact set up, as counts and words. It never holds a
/// secret, a token, the contact's address or anything the IdP sent.
async fn mail_completion_summary(state: &AppState, org: &Organization, progress: &Value) {
    let verified = progress["domains"]["verified"].as_u64().unwrap_or(0);
    let added = progress["domains"]["added"].as_u64().unwrap_or(0);
    let connection = match progress["connection"].as_str() {
        Some("submitted") => "submitted for your approval",
        Some("editing") => "saved as a draft, not yet submitted",
        Some("live") => "already live",
        _ => "not set up",
    };
    let directory = match progress["directory"]["tokens"].as_u64() {
        Some(n) => format!(" Directory sync: the link made {n} token(s); nothing is switched on until an owner does it."),
        None => String::new(),
    };
    let detail = format!(
        "Your organization's IT contact finished the setup through their link, and the link no \
         longer works. Domains added: {added}; verified: {verified}. Single sign-on: {connection}.{directory} \
         Nothing is live until an owner approves it in your organization's single sign-on settings."
    );
    let headline = "The IT setup for your organization is finished";
    let owners = match super::security_alert::owners(state, org).await {
        Ok(owners) => owners,
        Err(e) => {
            tracing::error!(org_id = %org.id, error = %e, "Could not list the owners for a completion summary");
            return;
        }
    };
    let org_domains = super::security_alert::org_domains(state, org.id)
        .await
        .unwrap_or_default();
    for owner in owners {
        let Ok(Some(user)) = state.storage.users().get(owner).await else {
            continue;
        };
        let Ok(addresses) = super::security_alert::own_addresses(state, &user, &org_domains).await
        else {
            continue;
        };
        for to in addresses {
            if let Err(e) = state
                .email_service
                .send_owner_security_notice(&to, user.name.as_deref(), &org.name, headline, &detail)
                .await
            {
                tracing::warn!(user_id = %owner, error = %e, "Completion summary not sent");
            }
        }
    }
}
