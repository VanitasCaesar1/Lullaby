//! The first-link proof of an SSO sign-in (enterprise SSO design §A.11, commit A13).
//!
//! An SSO sign-in whose subject has no link, for an address an existing account holds, ends at
//! `/sign-in/sso-confirm#p=<secret>` with a pending link (`sso_link_pending`) and the browser's
//! token in the `treato_sso_handoff` cookie. The person proves they hold the account and only
//! then are the link stored and the session made. The menu is the same for everyone (a passkey,
//! the authenticator app, an e-mail code), so the answers never say what the account has.
//!
//! - `POST /sso/link/passkey-options {pending}` -> `200 {publicKey}`: a discoverable challenge
//!   (empty allow list, user verification required) kept for this pending link.
//! - `POST /sso/link/email-code {pending}` -> `202 {"sent": true}` always; it sends only when
//!   the account may link by e-mail code.
//! - `POST /sso/link/verify {pending, method, proof}` -> `200 {handoff}` (and a fresh 60 second
//!   handoff cookie), `400 invalid_proof` for every wrong, unavailable or ineligible proof,
//!   `410 proof_pending_expired`, `429 proof_attempts_exceeded`, `503 sso_link_paused`.
//!
//! | Method | Accepted when |
//! |---|---|
//! | `passkey` | the assertion verifies with user verification, its user handle is the pending account, and the passkey is anchored for the organization |
//! | `totp` | the code is the account's current authenticator code (once), and the app is anchored |
//! | `email_code` | the account is not privileged and has no passkey and no authenticator app; the code is the one mailed for this link |
//! | password, backup code, phone code | never |
//!
//! After a proof, in one transaction: the link is stored, the pending row is consumed (of two
//! concurrent proofs one wins), the seat is written (rules 5 to 7 of §A.3 ran first) and the
//! session and its handoff are made. The limits are in `sso_link_limits`; failures raise
//! `Organization.Sso.ProofFailed` (the `Security.Alert` push), a link raises
//! `Organization.Sso.AccountLinked`.

use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;
use subtle::ConstantTimeEq;
use uuid::Uuid;

use treato_auth_core::{Claims, DiscoverableState, EmailOtpPurpose};
use treato_common::{Organization, SsoIdentity, SsoProviderType, User};
use treato_storage::{LinkedVia, SsoLink, SsoLinkPending, MAX_PENDING_ATTEMPTS};

use super::factor_anchor::{is_anchored_for_org, FactorId};
use super::security_alert::{self, Alert, AlertKind};
use super::sso::{handoff_cookie, public_sso_code, record_sso_sign_in};
use super::sso_flow::{decide_after_proof, handoff_hash, Decision, HANDOFF_TTL_SECS};
use super::sso_link_limits::{self as limits, FailureOutcome, Refused};
use crate::cookies::cookie_value;
use crate::error::ApiError;
use crate::protection::{self, Ctx, Who};
use crate::AppState;

/// A pending secret or browser token is 43 characters; anything longer is not ours.
const MAX_SECRET_LEN: usize = 128;
/// A code is six digits; anything longer is not one.
const MAX_CODE_LEN: usize = 16;
/// The cache key of the passkey challenge of a pending link.
const WEBAUTHN_PREFIX: &str = "sso_link:webauthn:";
const WEBAUTHN_TTL_SECS: u64 = 300;
/// E-mail codes one pending link may ask for, and per account per hour.
const SENDS_PER_PENDING: u64 = 3;
const SENDS_PER_ACCOUNT_HOUR: u64 = 10;

fn pending_expired() -> ApiError {
    ApiError::coded(
        StatusCode::GONE,
        "proof_pending_expired",
        "This sign-in took too long. Sign in again.",
    )
}

fn invalid_proof() -> ApiError {
    ApiError::coded(
        StatusCode::BAD_REQUEST,
        "invalid_proof",
        "That did not confirm your account.",
    )
}

fn unavailable() -> ApiError {
    Refused::Unavailable.into()
}

#[derive(Debug, Deserialize)]
pub struct PendingRequest {
    pub pending: String,
}

#[derive(Debug, Deserialize)]
pub struct VerifyRequest {
    pub pending: String,
    pub method: String,
    #[serde(default)]
    pub proof: serde_json::Value,
}

/// The live pending link for `secret`, when the request comes from the browser the IdP answered
/// (its cookie's hash equals the stored one, in constant time). A wrong secret, an expired
/// link and a foreign browser are the same `410`.
async fn load_pending(
    state: &AppState,
    headers: &HeaderMap,
    secret: &str,
) -> Result<SsoLinkPending, ApiError> {
    if secret.is_empty() || secret.len() > MAX_SECRET_LEN {
        return Err(pending_expired());
    }
    let pending = state
        .storage
        .sso_link_pending()
        .get(&handoff_hash(secret))
        .await?
        .ok_or_else(pending_expired)?;
    let same_browser = cookie_value(headers, super::sso::HANDOFF_COOKIE)
        .filter(|t| !t.is_empty() && t.len() <= MAX_SECRET_LEN)
        .is_some_and(|token| {
            bool::from(
                handoff_hash(&token)
                    .as_bytes()
                    .ct_eq(pending.browser_hash.as_bytes()),
            )
        });
    if same_browser {
        Ok(pending)
    } else {
        Err(pending_expired())
    }
}

async fn pending_org(state: &AppState, pending: &SsoLinkPending) -> Result<Organization, ApiError> {
    let org = state
        .storage
        .organizations()
        .get_organization(pending.organization_id)
        .await?
        .ok_or_else(pending_expired)?;
    // The organization may have been archived, or lost its connection, since the sign-in.
    super::organizations::require_active_for_sign_in(&org).map_err(|_| pending_expired())?;
    if org.sso_config.is_none() {
        return Err(pending_expired());
    }
    Ok(org)
}

/// Whether the account may link by e-mail code: it is not privileged and has no passkey and no
/// authenticator app (a verified phone does not bar it, §A.11).
async fn email_code_eligible(state: &AppState, user: &User) -> Result<bool, ApiError> {
    if user.totp_enabled && user.totp_secret.is_some() {
        return Ok(false);
    }
    if state.storage.passkeys().count_for_user(user.id).await? > 0 {
        return Ok(false);
    }
    Ok(!state
        .storage
        .organizations()
        .is_privileged_account(user.id)
        .await?)
}

/// The address a link code goes to: a verified address of the account on one of the
/// organization's verified domains (the one that sorts first, so the send and the check agree).
/// `None` when it has none: the proof menu does not change, the code is simply not sent.
async fn link_email_address(
    state: &AppState,
    org_id: Uuid,
    user: &User,
) -> Result<Option<String>, ApiError> {
    let domains = security_alert::approved_org_domains(state, org_id).await?;
    let mut candidates: Vec<String> = Vec::new();
    if user.email_verified {
        candidates.push(user.email.clone());
    }
    for credential in state.storage.credentials().list_by_user(user.id).await? {
        if credential.credential_type == treato_common::CredentialType::Email
            && credential.is_verified
        {
            candidates.push(credential.identifier);
        }
    }
    let mut on_org: Vec<String> = candidates
        .into_iter()
        .map(|a| a.trim().to_lowercase())
        .filter(|address| {
            address
                .rsplit_once('@')
                .and_then(|(_, d)| treato_auth_core::domain_verification::normalize_domain(d).ok())
                .is_some_and(|d| domains.contains(&d))
        })
        .collect();
    on_org.sort();
    Ok(on_org.into_iter().next())
}

fn client_ip(headers: &HeaderMap) -> String {
    let ip = super::login::extract_ip(headers);
    if ip.is_empty() {
        "unknown".to_string()
    } else {
        ip
    }
}

// ── POST /sso/link/passkey-options ──────────────────────────────────────────────────────────

/// `POST /sso/link/passkey-options {pending}`: a discoverable challenge for this pending link.
/// The same for every pending link, whatever the account has.
pub async fn link_passkey_options(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PendingRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let pending = load_pending(&state, &headers, &req.pending).await?;
    let (challenge, discoverable) = state
        .webauthn
        .start_discoverable_authentication()
        .map_err(ApiError::internal_from)?;
    let stored = state
        .cache
        .set(
            &format!("{WEBAUTHN_PREFIX}{}", pending.id_hash),
            &serde_json::to_string(&discoverable).map_err(ApiError::internal_from)?,
            WEBAUTHN_TTL_SECS,
        )
        .await
        .map_err(ApiError::internal_from)?;
    if !stored {
        return Err(unavailable());
    }
    Ok(Json(
        serde_json::to_value(&challenge).map_err(ApiError::internal_from)?,
    ))
}

// ── POST /sso/link/email-code ───────────────────────────────────────────────────────────────

/// `POST /sso/link/email-code {pending}`: `202 {"sent": true}` always. The code is mailed only
/// when the pending link and its account allow it; every other case is the same answer, so the
/// page learns nothing about the account.
pub async fn link_email_code(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PendingRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let pending = load_pending(&state, &headers, &req.pending).await?;
    if let Err(e) = send_link_code(&state, &headers, &pending).await {
        // The answer does not change; the reason goes to the log (never an address).
        tracing::info!(user_id = %pending.user_id, reason = e.code(), "SSO link code not sent");
    }
    Ok((StatusCode::ACCEPTED, Json(json!({ "sent": true }))))
}

async fn send_link_code(
    state: &AppState,
    headers: &HeaderMap,
    pending: &SsoLinkPending,
) -> Result<(), ApiError> {
    let org = pending_org(state, pending).await?;
    limits::gate(state, org.id, pending.user_id, &client_ip(headers)).await?;
    if pending.attempts >= MAX_PENDING_ATTEMPTS {
        return Err(Refused::TooMany.into());
    }
    let user = state
        .storage
        .users()
        .get(pending.user_id)
        .await?
        .ok_or_else(invalid_proof)?;
    if !email_code_eligible(state, &user).await? {
        return Err(invalid_proof());
    }
    let Some(address) = link_email_address(state, org.id, &user).await? else {
        return Err(invalid_proof());
    };
    for (key, limit, ttl) in [
        (
            format!("sso_link:sends:{}", pending.id_hash),
            SENDS_PER_PENDING,
            600,
        ),
        (
            format!(
                "sso_link:sends_h:{}:{}",
                user.id,
                Utc::now().timestamp() / 3600
            ),
            SENDS_PER_ACCOUNT_HOUR,
            7200,
        ),
    ] {
        match state.cache.incr_with_ttl(&key, ttl).await {
            Ok(Some(n)) if n <= limit => {}
            Ok(Some(_)) => return Err(Refused::TooMany.into()),
            _ => return Err(unavailable()),
        }
    }
    let request_id = state
        .email_otp_service
        .send_otp(&address, user.name.as_deref(), EmailOtpPurpose::SsoLink)
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "SSO link code not sent");
            unavailable()
        })?;
    if !state
        .storage
        .sso_link_pending()
        .set_otp_request(&pending.id_hash, request_id)
        .await?
    {
        return Err(pending_expired());
    }
    Ok(())
}

// ── POST /sso/link/verify ───────────────────────────────────────────────────────────────────

/// How the person proved the account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Passkey,
    Totp,
    EmailCode,
}

impl Method {
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "passkey" => Some(Self::Passkey),
            "totp" => Some(Self::Totp),
            "email_code" => Some(Self::EmailCode),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Passkey => "passkey",
            Self::Totp => "totp",
            Self::EmailCode => "email_code",
        }
    }

    fn linked_via(self) -> LinkedVia {
        match self {
            Self::EmailCode => LinkedVia::EmailCode,
            Self::Passkey | Self::Totp => LinkedVia::Proof,
        }
    }
}

/// `POST /sso/link/verify {pending, method, proof}`.
pub async fn link_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<VerifyRequest>,
) -> Response {
    match verify(&state, &headers, req).await {
        Ok(done) => {
            let mut response = Json(json!({ "handoff": done.handoff })).into_response();
            if let Ok(value) = HeaderValue::from_str(&handoff_cookie(
                &state,
                &done.browser_token,
                HANDOFF_TTL_SECS,
            )) {
                response.headers_mut().append(header::SET_COOKIE, value);
            }
            response
        }
        Err(e) => e.into_response(),
    }
}

struct Verified {
    handoff: String,
    browser_token: String,
}

async fn verify(
    state: &AppState,
    headers: &HeaderMap,
    req: VerifyRequest,
) -> Result<Verified, ApiError> {
    let pending = load_pending(state, headers, &req.pending).await?;
    let org = pending_org(state, &pending).await?;
    limits::gate(state, org.id, pending.user_id, &client_ip(headers)).await?;
    if pending.attempts >= MAX_PENDING_ATTEMPTS {
        return Err(Refused::TooMany.into());
    }
    let user = state.storage.users().get(pending.user_id).await?;

    let method = Method::parse(&req.method);
    let proved = match (&user, method) {
        (Some(user), Some(method)) => {
            check_proof(state, &org, &pending, user, method, &req.proof).await?
        }
        _ => false,
    };
    let (Some(user), Some(method), true) = (user, method, proved) else {
        return Err(failed(state, headers, &org, &pending, method).await);
    };

    // Rules 5 to 7 of §A.3 run after the proof: status, seat (created with the default role
    // when auto-provisioning is on), organization MFA.
    let seat = state
        .storage
        .organizations()
        .get_member(org.id, user.id)
        .await?;
    let idp_mfa = pending.amr.iter().any(|m| m == "idp_mfa");
    let identity = rebuild_identity(&pending, &user);
    let facts =
        super::sso_flow::directory_facts_after_proof(state, &org, &identity.email, user.id).await?;
    let create_seat = match decide_after_proof(&org, &user, seat.as_ref(), idp_mfa, facts.as_ref())
    {
        Decision::SignIn { create_seat } => create_seat,
        Decision::Refuse(refusal) => {
            // A person the directory lists who has just proved their account keeps the link, and
            // only the sign-in waits for the seat the worker makes (no seat is created here).
            if seat.is_none() && facts.as_ref().is_some_and(|f| f.awaiting_seat()) {
                link_only(state, &org, &pending, &user, method, &identity).await?;
            }
            return Err(ApiError::coded(
                StatusCode::FORBIDDEN,
                public_sso_code(refusal.code),
                refusal.message,
            ));
        }
        _ => return Err(ApiError::internal()),
    };

    let now = Utc::now();
    let mut tx = state.storage.begin().await?;
    // Of two concurrent proofs of one pending link exactly one gets the row.
    if state
        .storage
        .sso_link_pending()
        .consume_in(&mut tx, &pending.id_hash)
        .await?
        .is_none()
    {
        return Err(pending_expired());
    }
    let linked = state
        .storage
        .sso_links()
        .link_after_proof_in(
            &mut tx,
            &SsoLink {
                organization_id: org.id,
                idp_key: pending.idp_key.clone(),
                subject: pending.subject.clone(),
                name_id_format: pending.name_id_format.clone(),
                user_id: user.id,
                linked_at: now,
                linked_via: method.linked_via(),
            },
        )
        .await?;
    if !linked {
        // Somebody linked this subject to another account since: start over.
        return Err(pending_expired());
    }
    // A directory user waiting on this address now holds the account (phase E).
    for (directory_id, scim_user_id) in state
        .storage
        .scim()
        .link_pending_by_email_in(
            &mut tx,
            org.id,
            &identity.email.trim().to_lowercase(),
            user.id,
        )
        .await?
    {
        state
            .storage
            .scim()
            .enqueue_in(&mut tx, directory_id, scim_user_id)
            .await?;
    }
    super::sso_flow::write_seat_in(
        &mut tx,
        state,
        &org,
        &user,
        seat.as_ref(),
        create_seat,
        &identity,
    )
    .await?;
    let (secret, browser_token) = super::sso_flow::start_session_in(
        &mut tx,
        state,
        &org,
        &user,
        idp_mfa,
        pending.initiated,
        pending.flow_id.clone(),
    )
    .await?;
    // The IdP identity of this first sign-in (phase C): recorded with the session so an IdP
    // logout can end it. A row from before phase C has none, and commits as it always did.
    if let Some(hash) = pending
        .identity
        .get("idp_session_hash")
        .and_then(serde_json::Value::as_str)
        .filter(|h| !h.is_empty() && h.len() <= 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        super::sso_flow::record_idp_session_in(&mut tx, state, org.id, user.id, hash).await?;
    }
    tx.commit().await.map_err(ApiError::internal_from)?;

    // After the commit: the audit event (which fires the push), the e-mail and the sign-in
    // record.
    security_alert::raise(
        state,
        headers,
        Alert {
            kind: AlertKind::LinkAdded,
            scope: security_alert::Scope::Org(&org),
            user_id: Some(user.id),
            method: Some(method.as_str()),
            email: true,
            extra: None,
            actor: None,
        },
    )
    .await;
    let provider = if pending.idp_key.starts_with("oidc|") {
        "oidc"
    } else {
        "saml"
    };
    record_sso_sign_in(
        state,
        &org,
        headers,
        provider,
        &super::sso::SignedIn {
            user,
            new_account: false,
            handoff_secret: secret.clone(),
            browser_token: browser_token.clone(),
        },
        None,
    )
    .await;
    Ok(Verified {
        handoff: secret,
        browser_token,
    })
}

/// Store the link of a proof whose sign-in cannot finish yet (the directory has not made the
/// person's seat): the pending row is consumed, the account linked, the directory user that waited
/// on this address holds it, and the worker is queued. No seat, session or handoff.
async fn link_only(
    state: &AppState,
    org: &Organization,
    pending: &SsoLinkPending,
    user: &User,
    method: Method,
    identity: &SsoIdentity,
) -> Result<(), ApiError> {
    let mut tx = state.storage.begin().await?;
    if state
        .storage
        .sso_link_pending()
        .consume_in(&mut tx, &pending.id_hash)
        .await?
        .is_none()
    {
        return Err(pending_expired());
    }
    let linked = state
        .storage
        .sso_links()
        .link_after_proof_in(
            &mut tx,
            &SsoLink {
                organization_id: org.id,
                idp_key: pending.idp_key.clone(),
                subject: pending.subject.clone(),
                name_id_format: pending.name_id_format.clone(),
                user_id: user.id,
                linked_at: Utc::now(),
                linked_via: method.linked_via(),
            },
        )
        .await?;
    if !linked {
        return Err(pending_expired());
    }
    let scim = state.storage.scim();
    for (directory_id, scim_user_id) in scim
        .link_pending_by_email_in(
            &mut tx,
            org.id,
            &identity.email.trim().to_lowercase(),
            user.id,
        )
        .await?
    {
        scim.enqueue_in(&mut tx, directory_id, scim_user_id).await?;
    }
    tx.commit().await.map_err(ApiError::internal_from)?;
    Ok(())
}

/// What the sign-in recorded about the person, rebuilt from the pending link: the name, groups
/// and subject it kept, and the account's own address (the callback's was not kept).
fn rebuild_identity(pending: &SsoLinkPending, user: &User) -> SsoIdentity {
    let text = |key: &str| {
        pending
            .identity
            .get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
    };
    SsoIdentity {
        provider_type: if pending.idp_key.starts_with("oidc|") {
            SsoProviderType::Oidc
        } else {
            SsoProviderType::Saml
        },
        external_id: text("external_id").unwrap_or_else(|| pending.subject.clone()),
        email: user.email.clone(),
        name: text("name"),
        groups: pending
            .identity
            .get("groups")
            .and_then(serde_json::Value::as_array)
            .map(|groups| {
                groups
                    .iter()
                    .filter_map(|g| g.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
        raw_attributes: json!({}),
    }
}

/// Check one proof. `Ok(true)` only for a proof the table of the module doc accepts; every other
/// proof is `Ok(false)`; `Err` is the service's own trouble.
async fn check_proof(
    state: &AppState,
    org: &Organization,
    pending: &SsoLinkPending,
    user: &User,
    method: Method,
    proof: &serde_json::Value,
) -> Result<bool, ApiError> {
    match method {
        Method::Passkey => check_passkey(state, org, pending, user, proof).await,
        Method::Totp => check_totp(state, org, user, proof).await,
        Method::EmailCode => check_email_code(state, org, pending, user, proof).await,
    }
}

async fn check_passkey(
    state: &AppState,
    org: &Organization,
    pending: &SsoLinkPending,
    user: &User,
    proof: &serde_json::Value,
) -> Result<bool, ApiError> {
    let Ok(credential) =
        serde_json::from_value::<webauthn_rs::prelude::PublicKeyCredential>(proof.clone())
    else {
        return Ok(false);
    };
    // One answer per challenge: it is taken (and gone) whether or not the assertion verifies.
    let key = format!("{WEBAUTHN_PREFIX}{}", pending.id_hash);
    let Some(stored) = state
        .cache
        .get(&key)
        .await
        .map_err(ApiError::internal_from)?
    else {
        return Ok(false);
    };
    if !state
        .cache
        .delete(&key)
        .await
        .map_err(ApiError::internal_from)?
    {
        return Ok(false);
    }
    let Ok(discoverable) = serde_json::from_str::<DiscoverableState>(&stored) else {
        return Ok(false);
    };
    let Some(assertion) =
        super::passkey_login::verify_link_assertion(state, &discoverable, &credential).await
    else {
        return Ok(false);
    };
    if assertion.user_id != user.id || !assertion.user_verified {
        return Ok(false);
    }
    is_anchored_for_org(
        state,
        user.id,
        org.id,
        FactorId::Passkey(assertion.passkey_id),
    )
    .await
}

async fn check_totp(
    state: &AppState,
    org: &Organization,
    user: &User,
    proof: &serde_json::Value,
) -> Result<bool, ApiError> {
    let Some(code) = proof
        .as_str()
        .map(str::trim)
        .filter(|c| !c.is_empty() && c.len() <= MAX_CODE_LEN)
    else {
        return Ok(false);
    };
    let Some(secret) = user.totp_secret.as_deref().filter(|_| user.totp_enabled) else {
        return Ok(false);
    };
    // Anchoring first: an app the IdP could have set up proves nothing, and its code is not
    // spent on a refusal.
    if !is_anchored_for_org(state, user.id, org.id, FactorId::Totp).await? {
        return Ok(false);
    }
    super::totp::accept_totp_code(state, user, secret, code)
        .await
        .map_err(ApiError::internal_from)
}

async fn check_email_code(
    state: &AppState,
    org: &Organization,
    pending: &SsoLinkPending,
    user: &User,
    proof: &serde_json::Value,
) -> Result<bool, ApiError> {
    let Some(code) = proof
        .as_str()
        .map(str::trim)
        .filter(|c| !c.is_empty() && c.len() <= MAX_CODE_LEN)
    else {
        return Ok(false);
    };
    let Some(request_id) = pending.otp_request_id else {
        return Ok(false);
    };
    // Eligibility is read again: the account may have gained a factor since the code was sent.
    if !email_code_eligible(state, user).await? {
        return Ok(false);
    }
    let Some(address) = link_email_address(state, org.id, user).await? else {
        return Ok(false);
    };
    match state
        .email_otp_service
        .verify_otp(
            &request_id.to_string(),
            &address,
            code,
            EmailOtpPurpose::SsoLink,
        )
        .await
    {
        Ok(valid) => Ok(valid),
        Err(e) if e == treato_auth_core::email_otp::OTP_STORAGE_UNAVAILABLE => Err(unavailable()),
        // Wrong code, expired, burned, or no such request: all one answer.
        Err(_) => Ok(false),
    }
}

/// A proof failed: count it (the pending link, the account, the organization), raise the alert
/// and answer `400 invalid_proof`. When the counters themselves cannot be written the answer
/// is `503`: attempt limiting never silently stops.
async fn failed(
    state: &AppState,
    headers: &HeaderMap,
    org: &Organization,
    pending: &SsoLinkPending,
    method: Option<Method>,
) -> ApiError {
    if let Err(e) = state
        .storage
        .sso_link_pending()
        .record_failure(&pending.id_hash)
        .await
    {
        tracing::error!(error = %e, "Could not count a failed link proof");
        return unavailable();
    }
    let outcome: FailureOutcome = match limits::record_failure(state, org.id, pending.user_id).await
    {
        Ok(outcome) => outcome,
        Err(refused) => return refused.into(),
    };
    tracing::warn!(
        user_id = %pending.user_id,
        org_id = %org.id,
        account_stopped = outcome.account_stopped,
        "SSO link proof failed"
    );
    // The protection signals count it too (S2 and S4: the address against the account, and a
    // wrong code for it); never S1, as for every code verify.
    protection::code_failed(
        state,
        &Ctx::new(state, headers, None),
        Who::Account(pending.user_id),
    )
    .await;
    security_alert::raise(
        state,
        headers,
        Alert {
            kind: AlertKind::ProofFailed,
            scope: security_alert::Scope::Org(org),
            user_id: Some(pending.user_id),
            method: method.map(Method::as_str),
            // The push for every failure; the e-mail only for the first of the hour.
            email: outcome.account_hour == 1,
            extra: None,
            actor: None,
        },
    )
    .await;
    if outcome.org_paused {
        let until = Utc::now() + chrono::Duration::seconds(limits::PAUSE_SECS as i64);
        security_alert::raise(
            state,
            headers,
            Alert {
                kind: AlertKind::LinkProofsPaused,
                scope: security_alert::Scope::Org(org),
                user_id: None,
                method: None,
                email: true,
                extra: Some(json!({ "until": until.to_rfc3339() })),
                actor: None,
            },
        )
        .await;
    }
    invalid_proof()
}

// ── GET /organizations/:org_id/sso/link-status ──────────────────────────────────────────────

/// `GET /organizations/:org_id/sso/link-status` (owners and admins): whether the organization's
/// link proofs are paused and how many accounts hit the 30-day stop this month.
pub async fn get_link_status(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    super::sso::require_org_admin(&state, user_id, org_id).await?;
    let status = limits::status(&state, org_id).await?;
    Ok(Json(json!({
        "paused_until": status.paused_until.map(|t| t.to_rfc3339()),
        "accounts_over_monthly_limit": status.accounts_over_monthly_limit,
    })))
}

// ── POST /account/sso-links/allow ───────────────────────────────────────────────────────────

/// `POST /account/sso-links/allow` (an unbound session, step-up `sso_link_allow`): the holder
/// lets link proofs for their account run again after the 30-day stop. `204`.
#[utoipa::path(
    post,
    path = "/account/sso-links/allow",
    tag = "Account",
    operation_id = "allow_sso_linking",
    responses(
        (status = 204, description = "Success"),
        (status = 401, description = "Unauthorized", body = crate::openapi::ApiErrorPlain)
    ),
    security(("bearer" = []))
)]
pub async fn allow_sso_linking(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    // A bound session cannot be here: the route's policy refuses it. The check is repeated for
    // a caller that reaches the handler another way.
    crate::sso_binding::refuse_current_if_bound()?;
    let session_id = claims
        .sid
        .as_deref()
        .and_then(|sid| Uuid::parse_str(sid).ok())
        .ok_or_else(|| ApiError::unauthorized("session_required", "Sign in again to continue."))?;
    super::step_up::spend_account_proof(&state, &headers, user_id, session_id, "sso_link_allow")
        .await?;
    limits::lift_account_stop(&state, user_id).await?;
    tracing::info!(user_id = %user_id, "SSO link proofs allowed again");
    Ok(StatusCode::NO_CONTENT)
}

// ── GET /account/sso-links, DELETE /account/sso-links/:org_id ───────────────────────────────

/// `GET /account/sso-links`: the organizations whose sign-in is linked to the account, as
/// `{"links": [{"organization_id", "organization_name", "linked_at", "linked_via"}]}`. A session
/// bound to organization O sees only the link for O (design §A.5). Never the IdP key or subject.
#[utoipa::path(
    get,
    path = "/account/sso-links",
    tag = "Account",
    operation_id = "list_sso_links",
    responses(
        (status = 200, description = "Success", body = crate::openapi::SsoLinksResponse),
        (status = 401, response = crate::openapi::EmptyRefusal)
    ),
    security(("bearer" = []))
)]
pub async fn list_sso_links(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let only = crate::sso_binding::current_or_none().sso_org_id;
    let links = state
        .storage
        .sso_links()
        .list_for_user(user_id, only)
        .await?;
    Ok(Json(json!({
        "links": links
            .iter()
            .map(|link| json!({
                "organization_id": link.organization_id,
                "organization_name": link.organization_name,
                "linked_at": link.linked_at.to_rfc3339(),
                "linked_via": link.linked_via.as_str(),
            }))
            .collect::<Vec<_>>(),
    })))
}

/// `DELETE /account/sso-links/:org_id` (an unbound or widened session; account step-up
/// `sso_link_remove`): the holder ends the link between the account and the organization's
/// sign-in. `204`; `404 sso_link_not_found` when there is none.
///
/// The proof is spent only for an organization its factor was anchored for (`complete_step_up`
/// records it; migration 070), in the transaction that deletes the links and ends the account's
/// sessions bound to that organization, so a refusal or a missing link spends nothing. Allowed
/// for an account the organization manages as well: its next sign-in through the organization
/// meets the first-link proof again. Raises `sso_link_removed`.
#[utoipa::path(
    delete,
    path = "/account/sso-links/{org_id}",
    tag = "Account",
    operation_id = "remove_sso_link",
    params(("org_id" = uuid::Uuid, Path)),
    responses(
        (status = 204, description = "Success"),
        (status = 401, description = "Unauthorized", body = crate::openapi::ApiErrorCoded),
        (status = 404, description = "Not found", body = crate::openapi::ApiErrorCoded)
    ),
    security(("bearer" = []))
)]
pub async fn remove_sso_link(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    // A bound session cannot be here (the route's policy refuses it); repeated for a caller
    // that reaches the handler another way.
    crate::sso_binding::refuse_current_if_bound()?;
    let session_id = claims
        .sid
        .as_deref()
        .and_then(|sid| Uuid::parse_str(sid).ok())
        .ok_or_else(|| ApiError::unauthorized("session_required", "Sign in again to continue."))?;

    let mut tx = state.storage.begin().await?;
    let spent = super::step_up::spend_account_proof_for_org_in(
        &state,
        &mut tx,
        &headers,
        user_id,
        session_id,
        "sso_link_remove",
        org_id,
    )
    .await?;
    let removed = state
        .storage
        .sso_links()
        .delete_for_user_org_in(&mut tx, user_id, org_id)
        .await?;
    if removed == 0 {
        // Dropping the transaction leaves the proof unspent.
        return Err(ApiError::coded(
            StatusCode::NOT_FOUND,
            "sso_link_not_found",
            "Your account is not linked to that organization's sign-in.",
        ));
    }
    tx.commit().await.map_err(ApiError::internal_from)?;
    tracing::info!(user_id = %user_id, org_id = %org_id, "SSO link removed by its holder");

    match state.storage.organizations().get_organization(org_id).await {
        Ok(Some(org)) => {
            security_alert::raise(
                &state,
                &headers,
                Alert {
                    kind: AlertKind::LinkRemoved,
                    scope: security_alert::Scope::Org(&org),
                    user_id: Some(user_id),
                    method: spent.method.as_deref(),
                    email: true,
                    extra: None,
                    actor: None,
                },
            )
            .await;
        }
        Ok(None) => {}
        Err(e) => {
            tracing::error!(org_id = %org_id, error = %e, "Could not read the organization for a removed-link alert");
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_three_proofs_are_methods() {
        assert_eq!(Method::parse("passkey"), Some(Method::Passkey));
        assert_eq!(Method::parse("totp"), Some(Method::Totp));
        assert_eq!(Method::parse("email_code"), Some(Method::EmailCode));
        for never in [
            "password",
            "backup_code",
            "phone_code",
            "otp",
            "sms",
            "",
            "TOTP",
        ] {
            assert_eq!(Method::parse(never), None, "{never}");
        }
        assert_eq!(Method::Passkey.linked_via(), LinkedVia::Proof);
        assert_eq!(Method::Totp.linked_via(), LinkedVia::Proof);
        assert_eq!(Method::EmailCode.linked_via(), LinkedVia::EmailCode);
    }

    #[test]
    fn the_rebuilt_identity_keeps_name_groups_and_subject_and_no_raw_attributes() {
        let user = User::new("asha@hospital.example".into(), String::new());
        let pending = SsoLinkPending {
            id_hash: "h".into(),
            browser_hash: "b".into(),
            organization_id: Uuid::new_v4(),
            user_id: user.id,
            idp_key: "oidc|https://idp.example|client".into(),
            subject: "sub-1".into(),
            name_id_format: None,
            amr: vec!["sso".into()],
            initiated: treato_storage::Initiated::Sp,
            flow_id: None,
            identity: json!({"name": "Asha", "groups": ["a", "b"], "external_id": "https://idp.example sub-1"}),
            otp_request_id: None,
            created_at: Utc::now(),
            attempts: 0,
            expires_at: Utc::now(),
        };
        let identity = rebuild_identity(&pending, &user);
        assert_eq!(identity.provider_type, SsoProviderType::Oidc);
        assert_eq!(identity.external_id, "https://idp.example sub-1");
        assert_eq!(identity.name.as_deref(), Some("Asha"));
        assert_eq!(identity.groups, ["a", "b"]);
        assert_eq!(identity.raw_attributes, json!({}));
    }
}
