//! Issuing, reading and revoking an organization's IT setup link (enterprise SSO phase D, D4):
//! the owner's side of the portal in `setup_portal.rs`.
//!
//! - `POST /organizations/:org_id/setup-link {contact_email, intents, days}` an owner (or a
//!   platform admin acting by that power) names one address and what the link may do, and spends
//!   an **anchored** `setup_link_manage` proof (a passkey or the authenticator app anchored for the
//!   organization, never an emailed code) **on the transaction of the change**: a conflicting or
//!   refused issue leaves the proof unspent. The invitation is mailed after the commit, so a
//!   rolled-back issue sends nothing. The answer never carries the token: it exists only in the
//!   mail.
//! - `GET` shows the link: a masked contact, the expiry, whether it is locked.
//! - `DELETE` revokes it, on the proof's transaction too.
//!
//! Issuing sets `enterprise_started_at` (in the store), so a domain the contact verifies needs an
//! owner's approval. Every owner is alerted on issue and on a person's revoke; the issuer is named
//! to the contact only as "an owner of <organization>", never by name or address.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::Utc;
use lullaby_core::{Claims, JwtService};
use lullaby_storage::setup_links::{
    IssueError, IssuedByPower, NewSetupLink, RevokeReason, SetupLink,
};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::security_alert::{Alert, AlertKind, Scope};
use super::sso_approval::{require_owner, session_of};
use super::sso_draft::MemberActor;
use crate::error::ApiError;
use crate::AppState;

/// The proof purpose of issuing or revoking a setup link.
pub(super) const MANAGE_PURPOSE: &str = "setup_link_manage";

/// The intents this build serves. `scim` is served through phase E's directory cores (D8) while
/// `SCIM_ENABLED` is on, see [`served_intents`]; `audit_stream` waits for per-organization log
/// streams and is always refused.
pub const AVAILABLE_INTENTS: [&str; 3] = ["domain", "sso", "scim"];

/// The intents an owner may put on a link now: [`AVAILABLE_INTENTS`] less `scim` while directory
/// sync is switched off (a link that could do nothing is not worth issuing).
pub fn served_intents(state: &AppState) -> Vec<&'static str> {
    AVAILABLE_INTENTS
        .into_iter()
        .filter(|i| *i != "scim" || state.config.security.scim_enabled)
        .collect()
}

/// Intents the table accepts but this route refuses, and why they are not served.
const KNOWN_INTENTS: [&str; 4] = ["domain", "sso", "scim", "audit_stream"];

const DEFAULT_DAYS: i32 = 7;
const MAX_DAYS: i32 = 30;
const ISSUES_PER_ORG_PER_DAY: u64 = 5;
const ISSUES_PER_USER_PER_DAY: u64 = 20;
const DAY_SECS: u64 = 86_400;

#[derive(Debug, Deserialize)]
pub struct IssueRequest {
    contact_email: String,
    intents: Vec<String>,
    days: Option<i32>,
}

fn intent_unavailable() -> ApiError {
    ApiError::coded(
        StatusCode::BAD_REQUEST,
        "intent_unavailable",
        "That step is not available yet",
    )
}

/// The intents of a request: known ones only, each served by this build, sorted and de-duplicated
/// (a `CHECK` cannot hold a subquery, so the handler collapses duplicates).
fn clean_intents(state: &AppState, raw: &[String]) -> Result<Vec<String>, ApiError> {
    let served = served_intents(state);
    let mut intents: Vec<String> = Vec::new();
    for intent in raw {
        let intent = intent.trim();
        if !KNOWN_INTENTS.contains(&intent) {
            return Err(ApiError::coded(
                StatusCode::BAD_REQUEST,
                "invalid_intent",
                "Choose from domain, sso and scim",
            ));
        }
        if !served.contains(&intent) {
            return Err(intent_unavailable());
        }
        if !intents.iter().any(|i| i == intent) {
            intents.push(intent.to_string());
        }
    }
    intents.sort();
    if intents.is_empty() || intents.len() > 3 {
        return Err(ApiError::coded(
            StatusCode::BAD_REQUEST,
            "invalid_intent",
            "Choose one to three steps for the link",
        ));
    }
    Ok(intents)
}

fn allows_text(intent: &str) -> &'static str {
    match intent {
        "domain" => "Add the organization's domains and prove that it controls them",
        "sso" => "Set up the organization's SAML or OpenID Connect single sign-on and test it",
        "scim" => "Set up directory sync",
        _ => "Set up a step",
    }
}

/// `https://<issuer>/org-setup#t=<token>`: the token travels in the fragment, so it reaches no
/// server log, `Referer` or proxy.
fn link_url(state: &AppState, token: &str) -> String {
    format!(
        "{}/org-setup#t={token}",
        state.config.jwt.issuer.trim_end_matches('/')
    )
}

async fn count_issue(state: &AppState, kind: &str, id: Uuid, limit: u64) -> Result<(), ApiError> {
    let day = u64::try_from(Utc::now().timestamp()).unwrap_or(0) / DAY_SECS;
    let key = format!("setup_issue_{kind}:{id}:{day}");
    match state.cache.incr_with_ttl(&key, DAY_SECS).await {
        Ok(Some(count)) if count <= limit => Ok(()),
        Ok(Some(_)) => Err(ApiError::coded(
            StatusCode::TOO_MANY_REQUESTS,
            "setup_link_issue_limit",
            "Too many setup links issued today. Try again tomorrow",
        )),
        Ok(None) | Err(_) => Err(ApiError::unavailable(
            "service_unavailable",
            "Setup links are temporarily unavailable",
        )),
    }
}

async fn org_of(state: &AppState, org_id: Uuid) -> Result<lullaby_common::Organization, ApiError> {
    state
        .storage
        .organizations()
        .get_organization(org_id)
        .await?
        .ok_or_else(|| ApiError::not_found("organization_not_found", "Organization not found"))
}

fn actor_audit(member: MemberActor) -> lullaby_common::audit::AuditActor {
    super::sso_draft::Actor::from(member).audit()
}

/// `POST /organizations/:org_id/setup-link`: issue (and replace) the organization's link.
pub async fn issue_setup_link(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    Json(req): Json<IssueRequest>,
) -> Result<Response, ApiError> {
    // The route's policy refuses a bound session; repeated for a caller that gets here another way.
    crate::sso_binding::refuse_current_if_bound()?;
    let org = org_of(&state, org_id).await?;
    let member = require_owner(&state, user_id, &org).await?;
    let session_id = session_of(&claims)?;

    // Everything that can be refused for the request's own sake comes before the proof.
    let contact = super::admin_users::clean_email(&req.contact_email)?;
    let intents = clean_intents(&state, &req.intents)?;
    let days = req.days.unwrap_or(DEFAULT_DAYS);
    if !(1..=MAX_DAYS).contains(&days) {
        return Err(ApiError::coded(
            StatusCode::BAD_REQUEST,
            "invalid_days",
            "A setup link lasts 1 to 30 days",
        ));
    }
    count_issue(&state, "org", org_id, ISSUES_PER_ORG_PER_DAY).await?;
    count_issue(&state, "user", user_id, ISSUES_PER_USER_PER_DAY).await?;

    let token = super::coded_error::opaque("tsl_");
    let hash = JwtService::hash_refresh_token(&token);
    let power = match member {
        MemberActor::User(_) => IssuedByPower::Owner,
        MemberActor::PlatformAdmin(_) => IssuedByPower::PlatformAdmin,
    };
    let mut tx = state.storage.begin().await?;
    let spent = super::step_up::spend_account_proof_for_org_in(
        &state,
        &mut tx,
        &headers,
        user_id,
        session_id,
        MANAGE_PURPOSE,
        org_id,
    )
    .await?;
    let link = match state
        .storage
        .setup_links()
        .issue_in(
            &mut tx,
            &NewSetupLink {
                organization_id: org_id,
                token_hash: &hash,
                contact_email: &contact,
                intents: intents.clone(),
                issued_by: member.id(),
                power,
                days,
            },
        )
        .await
    {
        Ok(link) => link,
        // Dropping the transaction leaves the proof unspent.
        Err(IssueError::Conflict) => {
            return Err(ApiError::coded(
                StatusCode::CONFLICT,
                "setup_link_conflict",
                "A setup link was just issued for this organization. Reload and try again",
            ))
        }
        Err(IssueError::OrganizationNotFound) => {
            return Err(ApiError::not_found(
                "organization_not_found",
                "Organization not found",
            ))
        }
        Err(IssueError::Storage(e)) => return Err(e.into()),
    };
    tx.commit().await.map_err(ApiError::internal_from)?;

    // After the commit: the mail (nothing is sent for a rolled-back issue) and the alert.
    mail_invite(&state, &org, &link, &contact, &token).await;
    super::security_alert::raise(
        &state,
        &headers,
        Alert {
            kind: AlertKind::SetupLinkIssued,
            scope: Scope::Org(&org),
            user_id: Some(member.id()),
            method: spent.method.as_deref(),
            email: true,
            extra: Some(json!({ "intents": link.intents })),
            actor: Some(actor_audit(member)),
        },
    )
    .await;
    // The token is in the mail and nowhere else: not in this answer, not in the audit row.
    Ok(Json(link_body(&link, &contact)).into_response())
}

async fn mail_invite(
    state: &AppState,
    org: &lullaby_common::Organization,
    link: &SetupLink,
    contact: &str,
    token: &str,
) {
    let template = lullaby_common::EmailTemplate::SetupLinkInvite {
        org_name: org.name.clone(),
        link_url: link_url(state, token),
        expires_on: link.expires_at.format("%-d %b %Y").to_string(),
        allows: link
            .intents
            .iter()
            .map(|i| allows_text(i).to_string())
            .collect(),
    };
    if let Err(e) = state.email_service.send(contact, None, template).await {
        tracing::warn!(link_id = %link.id, error = %e, "Setup link invitation not sent");
    }
}

/// How far the contact got, for the owner's status and the completion summary: counts and words,
/// never a name, an address or a secret. `directory` is `null` unless the link carries `scim` and
/// the organization has a directory; then it holds the directory's state and how many tokens this
/// link made (revoked ones counted).
pub(super) async fn progress_of(state: &AppState, link: &SetupLink) -> Result<Value, ApiError> {
    let orgs = state.storage.organizations();
    let links = orgs.domain_links(link.organization_id).await?;
    let rows = orgs.list_domain_rows(link.organization_id).await?;
    let mine: Vec<_> = rows
        .iter()
        .filter(|r| links.get(&r.verification.id) == Some(&link.id))
        .collect();
    let verified = mine.iter().filter(|r| r.verification.verified).count();
    let approved = mine
        .iter()
        .filter(|r| r.verification.verified && r.approval.approved_at.is_some())
        .count();
    let org = org_of(state, link.organization_id).await?;
    let connection = match state.storage.sso_drafts().get(link.organization_id).await? {
        Some(draft) => draft.status.as_str(),
        None if org.sso_config.is_some() => "live",
        None => "none",
    };
    let mut directory = Value::Null;
    if link.has_intent("scim") {
        let scim = state.storage.scim();
        if let Some(found) = scim.directory_for_org(link.organization_id).await? {
            let made = scim
                .tokens(found.id)
                .await?
                .iter()
                .filter(|t| t.via_setup_link == Some(link.id))
                .count();
            directory = json!({ "state": found.state, "tokens": made });
        }
    }
    Ok(json!({
        "domains": { "added": mine.len(), "verified": verified, "approved": approved },
        "connection": connection,
        "directory": directory,
    }))
}

/// What the owner's side shows of a link: never the token, never the whole address.
fn link_body(link: &SetupLink, contact: &str) -> Value {
    let now = Utc::now();
    let state = if link.revoked_at.is_some() {
        "revoked"
    } else if link.expires_at <= now {
        "expired"
    } else if link.is_locked(now) {
        "locked"
    } else {
        "active"
    };
    json!({
        "id": link.id,
        "state": state,
        "contact_masked": super::sso::mask_email(contact),
        "intents": link.intents,
        "created_at": link.created_at,
        "expires_at": link.expires_at,
        "locked_until": link.locked_until.filter(|until| *until > now),
        "last_verified_at": link.last_verified_at,
    })
}

/// `GET /organizations/:org_id/setup-link`: `{link: null | {...}, available_intents}`, for owners,
/// admins and platform admins.
pub async fn get_setup_link(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    super::sso::require_org_admin(&state, user_id, org_id).await?;
    let link = state.storage.setup_links().active_for_org(org_id).await?;
    let body = match link {
        Some(link) => {
            let contact = link.contact_email.clone().unwrap_or_default();
            let mut body = link_body(&link, &contact);
            body["progress"] = progress_of(&state, &link).await?;
            Some(body)
        }
        None => None,
    };
    Ok(Json(json!({
        "link": body,
        "available_intents": served_intents(&state),
    })))
}

/// `DELETE /organizations/:org_id/setup-link`: revoke the active link, on the proof's transaction.
pub async fn revoke_setup_link(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    crate::sso_binding::refuse_current_if_bound()?;
    let org = org_of(&state, org_id).await?;
    let member = require_owner(&state, user_id, &org).await?;
    let session_id = session_of(&claims)?;
    let mut tx = state.storage.begin().await?;
    let spent = super::step_up::spend_account_proof_for_org_in(
        &state,
        &mut tx,
        &headers,
        user_id,
        session_id,
        MANAGE_PURPOSE,
        org_id,
    )
    .await?;
    let Some(link) = state
        .storage
        .setup_links()
        .revoke_in(&mut tx, org_id, Some(member.id()), RevokeReason::Revoked)
        .await?
    else {
        // Nothing to revoke: dropping the transaction leaves the proof unspent.
        return Err(ApiError::coded(
            StatusCode::NOT_FOUND,
            "no_setup_link",
            "There is no setup link to revoke",
        ));
    };
    tx.commit().await.map_err(ApiError::internal_from)?;
    super::security_alert::raise(
        &state,
        &headers,
        Alert {
            kind: AlertKind::SetupLinkRevoked,
            scope: Scope::Org(&org),
            user_id: Some(member.id()),
            method: spent.method.as_deref(),
            email: true,
            extra: None,
            actor: Some(actor_audit(member)),
        },
    )
    .await;
    tracing::info!(link_id = %link.id, "Setup link revoked");
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// The daily task: revoke every link past its expiry (reason `expired`), end its sessions, and
/// record `Organization.SetupLink.Expired` with the `system` actor for each. **No alert and no
/// mail**: nobody did anything. Returns how many links it expired.
pub async fn expire_due(state: &AppState) -> Result<usize, ApiError> {
    let expired = state.storage.setup_links().expire_due().await?;
    for link in &expired {
        let event = lullaby_common::audit::AuditEvent::new(
            lullaby_common::audit::key::ORGANIZATION_SETUP_LINK_EXPIRED,
        )
        .actor(lullaby_common::audit::AuditActor::system(
            "setup_link_expiry",
        ))
        .target(lullaby_common::audit::AuditTarget::new(
            "organization",
            link.organization_id,
        ))
        .org(link.organization_id)
        .metadata(json!({ "link_id": link.id, "revoked_reason": "expired" }));
        super::consents::record_event(state, event).await;
    }
    Ok(expired.len())
}

#[derive(Debug, Deserialize)]
pub struct ScrubContactRequest {
    email: String,
}

/// `POST /admin/setup-links/scrub-contact {email}` (a platform admin): remove an address from
/// every setup link row that holds it, for a person who asks and has no account, so account
/// erasure never reached them. Answers `{rows}`; records `SetupLink.ContactScrubbed` with the
/// count, never the address.
pub async fn scrub_contact(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: HeaderMap,
    Json(req): Json<ScrubContactRequest>,
) -> Result<Json<Value>, ApiError> {
    let email = super::admin_users::clean_email(&req.email)?;
    let rows = state.storage.setup_links().scrub_contact(&email).await?;
    let event = lullaby_common::audit::AuditEvent::new(
        lullaby_common::audit::key::SETUP_LINK_CONTACT_SCRUBBED,
    )
    .actor(lullaby_common::audit::AuditActor::admin(admin_id))
    .metadata(json!({ "rows": rows }));
    super::consents::record_event(&state, super::console_audit::with_request(event, &headers))
        .await;
    Ok(Json(json!({ "rows": rows })))
}
