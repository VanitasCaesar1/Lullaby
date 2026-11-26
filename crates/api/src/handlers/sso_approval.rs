//! Approval of changes to an organization's SSO connection (enterprise SSO design, Phase B,
//! commit B3a).
//!
//! An admin (or an owner, or a platform admin) saves a draft and submits it ([`super::sso_draft`]);
//! an **owner** or a platform admin approves it here. Approval always needs a fresh proof of
//! `sso_config_approve`, minted by a passkey or the authenticator app that is anchored for the
//! organization (design §A.9, §A.11): never a code to a phone or inbox, never IdP
//! re-authentication, whether or not `console_step_up_required` is on. The proof is spent in the
//! transaction that makes the draft live, so a refusal spends nothing. An owner may approve what
//! they submitted themselves (QB12); a single-owner organization is common.
//!
//! Removing the connection (`DELETE .../sso`, in `sso.rs`) takes the same proof and the same
//! owner, and is refused while enforcement is active: an admin must not be able to lift
//! enforcement by removing the connection.
//!
//! `GET .../sso/status` is the one source of the banner: the draft and where it is, whether
//! enforcement is active, and whether the caller can approve.

use axum::{
    extract::{Path, State},
    http::HeaderMap,
    Extension, Json,
};
use serde_json::{json, Value};
use treato_auth_core::Claims;
use treato_common::Organization;
use treato_storage::DraftStatus;
use uuid::Uuid;

use super::factor_anchor::{anchor_context, is_anchored, load_user_factors, FactorId};
use super::sso_draft::{diff, IfMatch, MemberActor};
use crate::error::ApiError;
use crate::AppState;

/// The proof purpose of approving or removing a connection.
pub(super) const APPROVE_PURPOSE: &str = "sso_config_approve";

/// `403 owner_required` unless `user_id` is an owner of `org` (its `owner_id` or an Owner seat) or
/// a platform admin. Returns whom they act as, as a [`MemberActor`]: the owner-only operations
/// take that type, and a setup-link actor cannot be one.
pub(super) async fn require_owner(
    state: &AppState,
    user_id: Uuid,
    org: &Organization,
) -> Result<MemberActor, ApiError> {
    // The one owner predicate, shared with the directory's exemption: `owner_id` or an `owner`
    // role row. The legacy `role` text is a mirror the writers keep in step, not a second source.
    if state.storage.scim().is_exempt(org.id, user_id).await? {
        return Ok(MemberActor::User(user_id));
    }
    if super::sso::is_platform_admin(state, user_id).await? {
        return Ok(MemberActor::PlatformAdmin(user_id));
    }
    Err(ApiError::coded(
        axum::http::StatusCode::FORBIDDEN,
        "owner_required",
        "Only an owner of the organization can do this",
    ))
}

/// The session a step-up proof is bound to.
pub(super) fn session_of(claims: &Claims) -> Result<Uuid, ApiError> {
    claims
        .sid
        .as_deref()
        .and_then(|sid| Uuid::parse_str(sid).ok())
        .ok_or_else(|| ApiError::unauthorized("session_required", "Sign in again to continue."))
}

fn organization_not_found() -> ApiError {
    ApiError::not_found("organization_not_found", "Organization not found")
}

/// The owners' mail for a submitted draft: what it changes, one line per field, a secret only as
/// "changed". It goes to every verified address of every owner, an address on the organization's
/// own domain included (QB10): the banner is the backstop for an owner who has no other. A failed
/// send is logged and never fails the submit.
pub(super) async fn mail_owners_the_request(
    state: &AppState,
    org: &Organization,
    changes: Vec<String>,
) {
    let owners = match super::security_alert::owners(state, org).await {
        Ok(owners) => owners,
        Err(e) => {
            tracing::error!(org_id = %org.id, error = %e, "Could not list the owners for an approval request");
            return;
        }
    };
    for owner in owners {
        let user = match state.storage.users().get(owner).await {
            Ok(Some(user)) => user,
            _ => continue,
        };
        let addresses = match super::security_alert::own_addresses(state, &user, &[]).await {
            Ok(addresses) => addresses,
            Err(e) => {
                tracing::error!(user_id = %owner, error = %e, "Could not read the addresses for an approval request");
                continue;
            }
        };
        for to in addresses {
            if let Err(e) = state
                .email_service
                .send_owner_change_notice(&to, user.name.as_deref(), &org.name, changes.clone())
                .await
            {
                tracing::warn!(user_id = %owner, error = %e, "Approval request not sent");
            }
        }
    }
}

/// `POST /organizations/:org_id/sso/draft/approve` (`If-Match`, `X-Treato-Step-Up`
/// `sso_config_approve`): an owner or platform admin makes the submitted draft live. `200
/// {version}`.
///
/// Refusals, in order: `403 owner_required`; `428 draft_version_required`; `404 draft_not_found`;
/// `409 draft_changed` (not the version sent); `409 draft_not_submitted`; `409 draft_not_tested`
/// (enforcement is active and no verified test of this version exists, QB4); `403
/// step_up_required` (no usable proof). None of the first six spends the proof.
pub async fn approve_draft(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    // The route's policy refuses a bound session; repeated for a caller that gets here another way.
    crate::sso_binding::refuse_current_if_bound()?;
    let org = state
        .storage
        .organizations()
        .get_organization(org_id)
        .await?
        .ok_or_else(organization_not_found)?;
    let actor = require_owner(&state, user_id, &org).await?;
    let session_id = session_of(&claims)?;
    let expected = match IfMatch::from_headers(&headers) {
        IfMatch::Absent => return Err(super::sso_draft::version_required()),
        IfMatch::Version(v) => v,
        // No draft has this version.
        IfMatch::Malformed => return Err(super::sso_draft::draft_changed()),
    };
    let draft = state
        .storage
        .sso_drafts()
        .get(org_id)
        .await?
        .ok_or_else(super::sso_draft::draft_not_found)?;
    if draft.version != expected {
        return Err(super::sso_draft::draft_changed());
    }
    if draft.status != DraftStatus::Submitted {
        return Err(ApiError::coded(
            axum::http::StatusCode::CONFLICT,
            "draft_not_submitted",
            "Submit the draft for approval first",
        ));
    }
    if super::org_sign_in::enforcement_active_now(&state, &org).await?
        && state
            .storage
            .sso_tests()
            .last_verified_at(org_id, draft.version)
            .await?
            .is_none()
    {
        return Err(ApiError::coded(
            axum::http::StatusCode::CONFLICT,
            "draft_not_tested",
            "Single sign-on is required for this organization. Test this change with a sign-in \
             before approving it",
        ));
    }
    let fields: Vec<String> = diff(org.sso_config.as_ref(), &draft.config)
        .into_iter()
        .map(|c| c.field)
        .collect();
    // `publish_draft_in` makes the draft live only over the live version it was written against,
    // so the live connection read above is the one it replaces.
    let key_change = super::sso_key::key_change(org.sso_config.as_ref(), &draft.config);

    let mut tx = state.storage.begin().await?;
    let spent = super::step_up::spend_account_proof_for_org_in(
        &state,
        &mut tx,
        &headers,
        user_id,
        session_id,
        APPROVE_PURPOSE,
        org_id,
    )
    .await?;
    let published = state
        .storage
        .organizations()
        .publish_draft_in(&mut tx, &draft, actor.id())
        .await?;
    if !published {
        // Dropping the transaction leaves the proof unspent.
        return Err(super::sso_draft::draft_changed());
    }
    if let Some((old_key, new_key)) = &key_change {
        // The old links stay, dormant under the old key, until an owner carries them over (B4).
        state
            .storage
            .sso_key_changes()
            .record_in(
                &mut tx,
                org_id,
                old_key,
                new_key,
                draft.version,
                Some(actor.id()),
            )
            .await?;
    }
    tx.commit().await.map_err(ApiError::internal_from)?;

    super::security_alert::raise(
        &state,
        &headers,
        super::security_alert::Alert {
            kind: super::security_alert::AlertKind::ChangeApproved,
            scope: super::security_alert::Scope::Org(&org),
            user_id: Some(user_id),
            method: spent.method.as_deref(),
            email: true,
            extra: Some(json!({ "version": draft.version, "fields": fields })),
            actor: None,
        },
    )
    .await;
    if key_change.is_some() {
        super::security_alert::raise(
            &state,
            &headers,
            super::security_alert::Alert {
                kind: super::security_alert::AlertKind::KeyChanged,
                scope: super::security_alert::Scope::Org(&org),
                user_id: Some(user_id),
                method: spent.method.as_deref(),
                email: true,
                extra: Some(json!({ "version": draft.version })),
                actor: None,
            },
        )
        .await;
    }
    Ok(Json(
        json!({ "version": draft.version, "key_changed": key_change.is_some() }),
    ))
}

/// Whether `user_id` holds a passkey or an enabled authenticator app that is anchored for `org_id`:
/// the factors that can mint `sso_config_approve` (design §A.9 and §A.11).
async fn has_anchored_factor(
    state: &AppState,
    user_id: Uuid,
    org_id: Uuid,
) -> Result<bool, ApiError> {
    let factors = load_user_factors(state, user_id).await?;
    let ctx = anchor_context(state, org_id).await?;
    Ok(factors
        .passkeys
        .iter()
        .any(|p| is_anchored(&factors, FactorId::Passkey(p.id), &ctx))
        || is_anchored(&factors, FactorId::Totp, &ctx))
}

/// `GET /organizations/:org_id/sso/status` (owner, admin or platform admin): the banner.
///
/// ```json
/// { "live": {"version", "approved_at"} | null,
///   "draft": {"version", "status", "submitted_by", "submitted_at", "updated_at", "tested"} | null,
///   "enforcement_active": bool, "can_approve": bool,
///   "key_change": {"version", "approved_at", "open", "counts", "carried_at", "closed"} | null }
/// ```
///
/// `key_change` is the latest change of the IdP key (B4): while it is `open`, `counts` are the
/// links left dormant under the old key by class (`owner`, `admin`, `privileged`, `migrated`,
/// `other`), which an owner may carry over.
///
/// `can_approve` is whether *this caller* could approve a submitted draft now: an owner (or a
/// platform admin) in an unbound session who holds an anchored passkey or authenticator app.
pub async fn get_status(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let org = super::sso::require_org_admin(&state, user_id, org_id).await?;
    let versions = state
        .storage
        .organizations()
        .sso_versions(org_id)
        .await?
        .ok_or_else(organization_not_found)?;
    let live = org.sso_config.as_ref().map(
        |_| json!({ "version": versions.config_version, "approved_at": versions.approved_at }),
    );
    let draft = match state.storage.sso_drafts().get(org_id).await? {
        Some(d) => {
            let tested = state
                .storage
                .sso_tests()
                .last_verified_at(org_id, d.version)
                .await?
                .is_some();
            Some(json!({
                "version": d.version,
                "status": d.status,
                "submitted_by": d.submitted_by,
                // True when a setup link wrote or submitted it: no user is behind it.
                "via_setup_link": d.via_setup_link.is_some(),
                "submitted_at": d.submitted_at,
                "updated_at": d.updated_at,
                "tested": tested,
            }))
        }
        None => None,
    };
    let can_approve = !crate::sso_binding::current_or_none().is_bound()
        && require_owner(&state, user_id, &org).await.is_ok()
        && has_anchored_factor(&state, user_id, org_id).await?;
    Ok(Json(json!({
        "live": live,
        "draft": draft,
        "enforcement_active": super::org_sign_in::enforcement_active_now(&state, &org).await?,
        "can_approve": can_approve,
        "key_change": super::sso_key::status_body(&state, org_id).await?,
    })))
}
