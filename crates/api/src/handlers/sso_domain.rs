//! Approving and removing an organization's domains (enterprise SSO design, Phase B, commit B3b).
//!
//! A verified domain governs (home-realm discovery, the SSO domain gate, the sign-in policy,
//! auto-join, Health's refusal of the hospital's mailbox) only once it is **approved**. An
//! organization that has not started enterprise SSO has its domains approved by the verification
//! itself (QB1, `mark_domain_verified`); from the first draft on, an owner approves each one here,
//! with a fresh proof of `sso_domain_approve` from an anchored passkey or authenticator app.
//!
//! Removing a domain that never governed is an admin's call. Removing an approved one takes an
//! owner and the same proof, because it deletes what the domain earned: in one transaction the
//! links of the accounts that have an address on it (managed accounts excepted, they were created
//! by the organization's own SSO), the bound sessions those links signed in, and the organization's
//! auto-join entry. Each account that lost a link gets the `sso_links_deleted` alert.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use serde_json::{json, Value};
use treato_auth_core::Claims;
use treato_common::audit::{key as audit_key, AuditEvent, AuditTarget};
use treato_storage::organizations::ApproveDomain;
use uuid::Uuid;

use super::sso_approval::{require_owner, session_of};
use crate::error::ApiError;
use crate::AppState;

/// The proof purpose of approving a domain and of removing an approved one.
const PURPOSE: &str = "sso_domain_approve";

fn domain_not_found() -> ApiError {
    ApiError::not_found(
        "domain_verification_not_found",
        "Domain verification not found",
    )
}

/// `POST /organizations/:org_id/domains/:domain_id/approve` (`X-Treato-Step-Up`
/// `sso_domain_approve`): an owner or platform admin approves a verified domain. `200
/// {approved: true}`; approving an approved domain is `200` and spends nothing.
///
/// `403 owner_required`; `404` for a row of another organization; `409 domain_not_verified`;
/// `403 step_up_required`. A refusal spends no proof.
pub async fn approve_domain(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Path((org_id, domain_id)): Path<(Uuid, Uuid)>,
) -> Result<Json<Value>, ApiError> {
    // The route's policy refuses a bound session; repeated for a caller that gets here another way.
    crate::sso_binding::refuse_current_if_bound()?;
    let orgs = state.storage.organizations();
    let org = orgs
        .get_organization(org_id)
        .await?
        .ok_or_else(|| ApiError::not_found("organization_not_found", "Organization not found"))?;
    let actor = require_owner(&state, user_id, &org).await?;
    let session_id = session_of(&claims)?;
    let row = orgs
        .list_domain_rows(org_id)
        .await?
        .into_iter()
        .find(|r| r.verification.id == domain_id)
        .ok_or_else(domain_not_found)?;
    if !row.verification.verified {
        return Err(ApiError::coded(
            StatusCode::CONFLICT,
            "domain_not_verified",
            "Verify the domain before approving it",
        ));
    }
    if row.approval.approved_at.is_some() {
        return Ok(Json(json!({ "approved": true })));
    }

    let mut tx = state.storage.begin().await?;
    let spent = super::step_up::spend_account_proof_for_org_in(
        &state, &mut tx, &headers, user_id, session_id, PURPOSE, org_id,
    )
    .await?;
    match orgs
        .approve_domain_in(&mut tx, org_id, domain_id, actor.id())
        .await?
    {
        ApproveDomain::Approved | ApproveDomain::AlreadyApproved => {}
        ApproveDomain::NotVerified => {
            return Err(ApiError::coded(
                StatusCode::CONFLICT,
                "domain_not_verified",
                "Verify the domain before approving it",
            ))
        }
        ApproveDomain::NotFound => return Err(domain_not_found()),
    }
    tx.commit().await.map_err(ApiError::internal_from)?;

    super::security_alert::raise(
        &state,
        &headers,
        super::security_alert::Alert {
            kind: super::security_alert::AlertKind::DomainApproved,
            scope: super::security_alert::Scope::Org(&org),
            user_id: Some(user_id),
            method: spent.method.as_deref(),
            email: true,
            extra: Some(json!({ "domain": row.verification.domain })),
            actor: None,
        },
    )
    .await;
    Ok(Json(json!({ "approved": true })))
}

/// `DELETE /organizations/:org_id/domains/:domain_id`: an admin removes a domain that never
/// governed; an owner (or platform admin) with `X-Treato-Step-Up` `sso_domain_approve` removes an
/// approved one, and with it the links the domain earned. `204`.
pub async fn remove_domain(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Path((org_id, domain_id)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    crate::sso_binding::refuse_current_if_bound()?;
    super::sso::require_domain_admin(&state, user_id, org_id).await?;
    let orgs = state.storage.organizations();
    let org = orgs
        .get_organization(org_id)
        .await?
        .ok_or_else(|| ApiError::not_found("organization_not_found", "Organization not found"))?;
    let row = orgs
        .list_domain_rows(org_id)
        .await?
        .into_iter()
        .find(|r| r.verification.id == domain_id)
        .ok_or_else(domain_not_found)?;
    let approved = row.approval.approved_at.is_some();

    let mut tx = state.storage.begin().await?;
    if approved {
        require_owner(&state, user_id, &org).await?;
        let session_id = session_of(&claims)?;
        super::step_up::spend_account_proof_for_org_in(
            &state, &mut tx, &headers, user_id, session_id, PURPOSE, org_id,
        )
        .await?;
    }
    let Some((domain, was_approved)) = orgs.remove_domain_in(&mut tx, org_id, domain_id).await?
    else {
        return Err(domain_not_found());
    };
    if was_approved != approved {
        // Approved between the read and the delete: nothing was spent for it. Drop the
        // transaction and let the caller look again.
        return Err(ApiError::coded(
            StatusCode::CONFLICT,
            "domain_changed",
            "The domain changed. Reload it and try again",
        ));
    }
    // Only an approved domain could have earned a link.
    let users = if approved {
        state
            .storage
            .sso_links()
            .delete_for_domain_in(&mut tx, org_id, &domain)
            .await?
    } else {
        Vec::new()
    };
    tx.commit().await.map_err(ApiError::internal_from)?;

    let event = AuditEvent::new(audit_key::ORGANIZATION_DOMAIN_REMOVED)
        .actor(super::sso_draft::Actor::User(user_id).audit())
        .target(AuditTarget::new("organization", org_id))
        .org(org_id)
        .metadata(json!({
            "domain": domain,
            "approved": approved,
            "links_deleted": users.len(),
        }));
    let event = super::console_audit::org_route_event(
        &state,
        super::console_audit::with_request(event, &headers),
    )
    .await;
    super::consents::record_event(&state, event).await;
    for user in users {
        super::security_alert::raise_links_deleted(
            &state,
            &headers,
            user,
            &[org_id],
            "domain_removed",
            true,
        )
        .await;
    }
    Ok(StatusCode::NO_CONTENT)
}
