//! A SAML connection's SP key life cycle: rotate, promote, cancel and
//! revoke. `POST /organizations/:org_id/sso/saml/sp-key/{rotate,promote,revoke}` and
//! `DELETE .../sp-key/next`.
//!
//! * **Rotate** publishes a `next` key; the public metadata then lists both certificates, and the
//!   IdP administrator imports the new one.
//! * **Promote** makes `next` the signing key and retires the old one for seven days, during which
//!   assertions encrypted to the old certificate still decrypt; `409 retired_key_pending` while an
//!   earlier retired key is unwiped.
//! * **Cancel** wipes an unpromoted `next`.
//! * **Revoke** wipes every key now and makes a new active one in the same transaction: the answer
//!   to a stolen key.
//!
//! Who: an owner of the organization (an anchored step-up proof, purpose `sso_sp_key_change`,
//! spent on the change's own transaction) or a platform admin acting by that power (a console
//! proof, `console_org_sp_key_change`). A bound SSO session is refused by the route policy, and a
//! setup link has no route here at all. A rotation, a promotion and a revoke raise a
//! `Security.Alert` to the owners with fixed text; none of it, nor any audit row, names a key, a
//! certificate or a fingerprint.
//!
//! **Order of work**, cheapest first, so nothing costly or irreversible is done for a caller the
//! change will refuse: who may act ([`check`]); a proof the change could spend ([`check_proof`],
//! which reads it without spending); the state the change needs, which a `409` would refuse
//! anyway ([`check_state`]; re-checked under the lock); the organization's key-generation budget
//! ([`within_generation_budget`]); the RSA-3072 key itself, outside any transaction; and last the
//! transaction that spends the proof and makes the change. A refused change therefore leaves an
//! owner's proof and a platform admin's console proof unspent.

use axum::{
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    Extension, Json,
};
use lullaby_common::audit::{key as audit_key, AuditEvent, AuditTarget};
use lullaby_common::Organization;
use lullaby_core::saml_keys::SpKeyError;
use lullaby_core::Claims;
use lullaby_storage::saml_sp_keys::{PromoteError, RotateError, SamlSpKeyStore, SpKeyStatus};
use serde_json::json;
use uuid::Uuid;

use super::security_alert::{Alert, AlertKind, Scope};
use super::sso_approval::{require_owner, session_of};
use super::sso_draft::{Actor, MemberActor};
use crate::error::{ApiError, ErrorCode};
use crate::AppState;

/// The anchored proof purpose of every step of this module.
pub(super) const PURPOSE: &str = "sso_sp_key_change";

/// Who is acting and how the change was paid for.
struct Authorized {
    org: Organization,
    member: MemberActor,
    /// The anchored proof of an owner, spent on the change's transaction; `None` for a platform
    /// admin by power (the console proof was spent already).
    method: Option<String>,
}

type Tx = lullaby_storage::Tx;

/// The cheap checks, before any work is done on the caller's behalf: the organization exists and
/// the caller is an owner of it or a platform admin. Nothing here spends a proof or opens a
/// transaction, so a caller who is not allowed cannot make the server generate a key.
async fn check(
    state: &AppState,
    user_id: Uuid,
    org_id: Uuid,
) -> Result<(Organization, MemberActor), ApiError> {
    // The route's policy refuses a bound session; repeated for a caller that gets here another way.
    crate::sso_binding::refuse_current_if_bound()?;
    let org = state
        .storage
        .organizations()
        .get_organization(org_id)
        .await?
        .ok_or_else(|| {
            ApiError::from_code(ErrorCode::OrganizationNotFound, "Organization not found")
        })?;
    let member = require_owner(state, user_id, &org).await?;
    Ok((org, member))
}

/// Pay for the change: a platform admin by power spends the console proof, an owner an anchored
/// passkey or authenticator proof for this organization on the transaction that makes the change
/// (a failed change leaves it unspent). Done after any key generation, so the transaction and the
/// proof are not held while the key is made.
async fn pay(
    state: &AppState,
    user_id: Uuid,
    claims: &Claims,
    step_up: &super::console_guard::StepUp,
    headers: &HeaderMap,
    org: Organization,
    member: MemberActor,
) -> Result<(Authorized, Tx), ApiError> {
    let org_id = org.id;
    let mut tx = state.storage.begin().await?;
    let method = match member {
        MemberActor::PlatformAdmin(_) => {
            step_up
                .require(state, super::console_guard::ConsolePurpose::OrgSpKeyChange)
                .await?;
            None
        }
        MemberActor::User(_) => {
            let session = session_of(claims)?;
            let spent = super::step_up::spend_account_proof_for_org_in(
                state, &mut tx, headers, user_id, session, PURPOSE, org_id,
            )
            .await?;
            spent.method
        }
    };
    Ok((
        Authorized {
            org,
            member,
            method,
        },
        tx,
    ))
}

/// [`check`], [`check_proof`] and [`check_state`], then [`pay`], for the steps that make no key.
async fn authorize(
    state: &AppState,
    user_id: Uuid,
    claims: &Claims,
    step_up: &super::console_guard::StepUp,
    headers: &HeaderMap,
    org_id: Uuid,
    change: Change,
) -> Result<(Authorized, Tx), ApiError> {
    let (org, member) = check(state, user_id, org_id).await?;
    check_proof(state, user_id, claims, step_up, headers, org_id, member).await?;
    check_state(state, org_id, change).await?;
    pay(state, user_id, claims, step_up, headers, org, member).await
}

/// Which step is about to be paid for, for the state it needs ([`check_state`]).
#[derive(Clone, Copy)]
enum Change {
    Rotate,
    Promote,
    Cancel,
}

fn sp_key_missing() -> ApiError {
    conflict(
        ErrorCode::SpKeyMissing,
        "This connection has no SP key yet: prepare it first",
    )
}

fn next_key_exists() -> ApiError {
    conflict(
        ErrorCode::NextKeyExists,
        "A next key is already published: promote or cancel it first",
    )
}

fn no_next_to_promote() -> ApiError {
    conflict(ErrorCode::NoNextKey, "There is no next key to promote")
}

fn no_next_to_cancel() -> ApiError {
    conflict(ErrorCode::NoNextKey, "There is no next key to cancel")
}

fn retired_key_pending() -> ApiError {
    conflict(
        ErrorCode::RetiredKeyPending,
        "The previous key is still kept for decryption. Wait for it to be wiped, or revoke the keys",
    )
}

/// The proof the change will spend must be one it could spend: present, bound to this user and
/// session, of the right purpose, unspent and unexpired, and for an owner anchored to a factor
/// and to this organization. Read, not spent (the change spends it on its own transaction), so a
/// caller with no proof, or a stale or foreign one, is refused before a key is generated.
async fn check_proof(
    state: &AppState,
    user_id: Uuid,
    claims: &Claims,
    step_up: &super::console_guard::StepUp,
    headers: &HeaderMap,
    org_id: Uuid,
    member: MemberActor,
) -> Result<(), ApiError> {
    match member {
        MemberActor::PlatformAdmin(_) => {
            step_up
                .check(state, super::console_guard::ConsolePurpose::OrgSpKeyChange)
                .await
        }
        MemberActor::User(_) => {
            let session = session_of(claims)?;
            super::step_up::check_account_proof_for_org(
                state, headers, user_id, session, PURPOSE, org_id,
            )
            .await
        }
    }
}

/// The `409`s a step would answer from the keys as they are now, answered before the proof is
/// spent (a platform admin's console proof is spent outside the change's transaction, so a
/// refusal after it would burn it) and, for a rotation, before a key is generated for nothing. The
/// storage step checks the same under its lock, which decides if the keys changed meanwhile.
async fn check_state(state: &AppState, org_id: Uuid, change: Change) -> Result<(), ApiError> {
    let rows = state.storage.saml_sp_keys().list_for_org(org_id).await?;
    let has = |status: SpKeyStatus| rows.iter().any(|r| r.status == Some(status));
    match change {
        Change::Rotate if !has(SpKeyStatus::Active) => Err(sp_key_missing()),
        Change::Rotate if has(SpKeyStatus::Next) => Err(next_key_exists()),
        Change::Promote if has(SpKeyStatus::Retired) => Err(retired_key_pending()),
        Change::Promote if !has(SpKeyStatus::Next) => Err(no_next_to_promote()),
        Change::Cancel if !has(SpKeyStatus::Next) => Err(no_next_to_cancel()),
        _ => Ok(()),
    }
}

/// The window of the SP key generation budget (`ratelimit.rs`).
const HOUR_SECS: u64 = 3600;

/// An organization's owners may make a few keys an hour (`429 sp_key_rate_limited`), counted only
/// once the caller's proof is known to be good, so the budget is not spent by callers who have
/// none. Generation costs CPU on a blocking thread and one of two slots that a first save and
/// `prepare` share.
async fn within_generation_budget(state: &AppState, org_id: Uuid) -> Result<(), ApiError> {
    if state
        .public_rate_limiter
        .sp_key_generation()
        .check_shared(&state.cache, &org_id.to_string())
        .await
    {
        return Ok(());
    }
    tracing::warn!(org_id = %org_id, "SP key generations of an organization exceeded");
    Err(ApiError::from_code(
        ErrorCode::SpKeyRateLimited,
        "Too many SP key changes for this organization. Try again later",
    )
    .with_retry_after(HOUR_SECS))
}

fn creator(member: MemberActor) -> Option<Uuid> {
    Actor::from(member).user_id()
}

fn key_error(org_id: Uuid, err: SpKeyError) -> ApiError {
    match err {
        SpKeyError::Unavailable => ApiError::from_code(
            ErrorCode::SecretsMasterKeyRequired,
            "This server cannot hold a signing key: SECRETS_MASTER_KEYS is not set",
        ),
        SpKeyError::Unusable | SpKeyError::Generation => {
            tracing::error!(org_id = %org_id, "SP key generation failed");
            ApiError::internal()
        }
        SpKeyError::Storage(e) => e.into(),
    }
}

fn conflict(code: ErrorCode, message: &'static str) -> ApiError {
    ApiError::from_code(code, message)
}

/// The audit row of a step (never a key) and, for the steps that warrant one, the owners' alert.
async fn record(
    state: &AppState,
    headers: &HeaderMap,
    auth: &Authorized,
    key: &'static str,
    kind: Option<AlertKind>,
    metadata: serde_json::Value,
) {
    let actor = Actor::from(auth.member).audit();
    match kind {
        Some(kind) => {
            super::security_alert::raise(
                state,
                headers,
                Alert {
                    kind,
                    scope: Scope::Org(&auth.org),
                    user_id: Some(auth.member.id()),
                    method: auth.method.as_deref(),
                    email: true,
                    extra: Some(metadata),
                    actor: Some(actor),
                },
            )
            .await
        }
        None => {
            let event = AuditEvent::new(key)
                .actor(actor)
                .target(AuditTarget::new("organization", auth.org.id))
                .org(auth.org.id)
                .metadata(metadata);
            super::consents::record_event(state, super::console_audit::with_current_request(event))
                .await;
        }
    }
}

fn answer(state: &AppState, org: &Organization, extra: serde_json::Value) -> Response {
    let base = super::sso::base_url(state);
    let mut body = json!({ "metadata_url": format!("{base}/sso/saml/{}/metadata", org.slug) });
    if let (Some(map), Some(more)) = (body.as_object_mut(), extra.as_object()) {
        map.extend(more.clone());
    }
    Json(body).into_response()
}

/// `POST .../sp-key/rotate`: publish a next key.
pub async fn rotate_sp_key(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    step_up: super::console_guard::StepUp,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let (org, member) = check(&state, user_id, org_id).await?;
    check_proof(&state, user_id, &claims, &step_up, &headers, org_id, member).await?;
    check_state(&state, org_id, Change::Rotate).await?;
    within_generation_budget(&state, org_id).await?;
    let key = state
        .saml_keys
        .new_key(org_id, &org.slug)
        .await
        .map_err(|e| key_error(org_id, e))?;
    let (auth, mut tx) = pay(&state, user_id, &claims, &step_up, &headers, org, member).await?;
    match SamlSpKeyStore::rotate_in(&mut tx, org_id, &key, creator(auth.member)).await {
        Ok(()) => {}
        Err(RotateError::NoActiveKey) => return Err(sp_key_missing()),
        Err(RotateError::NextExists) => return Err(next_key_exists()),
        Err(RotateError::Storage(e)) => return Err(e.into()),
    }
    tx.commit().await.map_err(ApiError::internal_from)?;
    state.saml_keys.invalidate_org(org_id);
    record(
        &state,
        &headers,
        &auth,
        audit_key::ORGANIZATION_SSO_SP_KEY_ROTATED,
        Some(AlertKind::SpKeyRotated),
        json!({ "step": "published" }),
    )
    .await;
    Ok(answer(
        &state,
        &auth.org,
        json!({ "sp_key": super::sso_saml::sp_key_json_as(&state, org_id, Some(auth.member)).await }),
    ))
}

/// `POST .../sp-key/promote`: the next key signs and decrypts first; the old one is kept seven
/// days.
pub async fn promote_sp_key(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    step_up: super::console_guard::StepUp,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let (auth, mut tx) = authorize(
        &state,
        user_id,
        &claims,
        &step_up,
        &headers,
        org_id,
        Change::Promote,
    )
    .await?;
    let promoted = match SamlSpKeyStore::promote_in(&mut tx, org_id).await {
        Ok(p) => p,
        Err(PromoteError::NoNext) => return Err(no_next_to_promote()),
        Err(PromoteError::RetiredPending) => return Err(retired_key_pending()),
        Err(PromoteError::Storage(e)) => return Err(e.into()),
    };
    tx.commit().await.map_err(ApiError::internal_from)?;
    state.saml_keys.invalidate_org(org_id);
    record(
        &state,
        &headers,
        &auth,
        audit_key::ORGANIZATION_SSO_SP_KEY_ROTATED,
        Some(AlertKind::SpKeyRotated),
        json!({ "step": "promoted" }),
    )
    .await;
    Ok(answer(
        &state,
        &auth.org,
        json!({
            "retired_key_wiped_after": promoted.wipe_after,
            "sp_key": super::sso_saml::sp_key_json_as(&state, org_id, Some(auth.member)).await,
        }),
    ))
}

/// `DELETE .../sp-key/next`: drop an unpromoted next key.
pub async fn cancel_next_sp_key(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    step_up: super::console_guard::StepUp,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let (auth, mut tx) = authorize(
        &state,
        user_id,
        &claims,
        &step_up,
        &headers,
        org_id,
        Change::Cancel,
    )
    .await?;
    if !SamlSpKeyStore::cancel_next_in(&mut tx, org_id).await? {
        return Err(no_next_to_cancel());
    }
    tx.commit().await.map_err(ApiError::internal_from)?;
    state.saml_keys.invalidate_org(org_id);
    record(
        &state,
        &headers,
        &auth,
        audit_key::ORGANIZATION_SSO_SP_KEY_ROTATED,
        None,
        json!({ "step": "cancelled" }),
    )
    .await;
    Ok(answer(
        &state,
        &auth.org,
        json!({ "sp_key": super::sso_saml::sp_key_json_as(&state, org_id, Some(auth.member)).await }),
    ))
}

/// `POST .../sp-key/revoke`: wipe every key and make a new one, at once.
pub async fn revoke_sp_key(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    step_up: super::console_guard::StepUp,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let (org, member) = check(&state, user_id, org_id).await?;
    check_proof(&state, user_id, &claims, &step_up, &headers, org_id, member).await?;
    within_generation_budget(&state, org_id).await?;
    let key = state
        .saml_keys
        .new_key(org_id, &org.slug)
        .await
        .map_err(|e| key_error(org_id, e))?;
    let (auth, mut tx) = pay(&state, user_id, &claims, &step_up, &headers, org, member).await?;
    let wiped =
        SamlSpKeyStore::revoke_all_and_replace_in(&mut tx, org_id, &key, creator(auth.member))
            .await?;
    tx.commit().await.map_err(ApiError::internal_from)?;
    state.saml_keys.invalidate_org(org_id);
    record(
        &state,
        &headers,
        &auth,
        audit_key::ORGANIZATION_SSO_SP_KEY_REVOKED,
        Some(AlertKind::SpKeyRevoked),
        json!({ "wiped": wiped }),
    )
    .await;
    Ok(answer(
        &state,
        &auth.org,
        json!({
            "wiped": wiped,
            "sp_key": super::sso_saml::sp_key_json_as(&state, org_id, Some(auth.member)).await,
        }),
    ))
}
