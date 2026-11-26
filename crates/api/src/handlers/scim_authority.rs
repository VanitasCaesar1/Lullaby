//! Who the directory governs (enterprise SSO phase E, E5): whether an organization's directory is
//! the source of truth, and, with E5a, the switch itself, its dry run and the exemptions.
//!
//! "Authoritative" only counts while `SCIM_ENABLED` is on: with the flag off nothing SCIM reaches a
//! sign-in, a seat or a policy.

use axum::http::StatusCode;
use lullaby_storage::scim::DirectoryState;
use uuid::Uuid;

use crate::error::ApiError;
use crate::AppState;

/// Whether the organization has a directory that is authoritative (and directory sync is on).
pub(crate) async fn directory_authoritative(
    state: &AppState,
    org_id: Uuid,
) -> Result<bool, ApiError> {
    if !state.config.security.scim_enabled {
        return Ok(false);
    }
    Ok(state
        .storage
        .scim()
        .directory_for_org(org_id)
        .await?
        .is_some_and(|d| d.state() == DirectoryState::Authoritative))
}

/// `409 directory_authoritative`: what an auto-provisioning or auto-join change is refused with
/// while the directory decides who has a seat.
pub(crate) fn directory_authoritative_error() -> ApiError {
    ApiError::coded(
        StatusCode::CONFLICT,
        "directory_authoritative",
        "Your directory decides who gets a seat, so automatic accounts and auto-join are off. \
         Pause directory sync first",
    )
}

// ---- the switch (E5a) ----------------------------------------------------------------------
//
// Who may do what to a directory's state (QE5):
// - **pause** (observing or authoritative to paused): an owner, no step-up (it only stops changes;
//   an administrator cannot, founder 2 Nov 2026: owners only, as Slack and Okta);
// - **resume** (paused to the state it had): an owner, no step-up;
// - **to or from `authoritative`**, and a **seat rule** change: an owner (or platform admin) with an
//   anchored `scim_authority` proof, spent on the change's own transaction.
//
// Every core takes a [`MemberActor`]: a setup-link actor cannot become one, so it cannot switch.

use axum::{
    extract::{Path, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::Duration;
use lullaby_common::audit::{key, AuditEvent, AuditTarget};
use lullaby_core::Claims;
use lullaby_storage::scim::{ScimDirectory, SeatRule};
use serde::Deserialize;
use serde_json::{json, Value};

use super::security_alert::{Alert, AlertKind, Scope};
use super::sso_approval::{require_owner, session_of};
use super::sso_draft::{Actor, MemberActor};

/// The proof purpose of switching a directory or changing its seat rule.
pub(super) const AUTHORITY_PURPOSE: &str = "scim_authority";
/// A dry run counts for a switch this long.
pub const DRY_RUN_VALID_HOURS: i64 = 24;

fn conflict(code: &'static str, message: &'static str) -> ApiError {
    ApiError::coded(StatusCode::CONFLICT, code, message)
}

#[derive(Debug, Deserialize)]
pub struct StateRequest {
    pub state: Option<String>,
    pub seat_rule: Option<String>,
}

/// What a state core did, for [`announce`].
pub(crate) struct Moved {
    from: String,
    to: String,
    seat_rule: String,
}

/// The dry run's answer as the owner reads it: counts, and the unknown seats with masked
/// addresses.
fn dry_run_body(report: &lullaby_storage::scim::DryRunReport, directory: &ScimDirectory) -> Value {
    json!({
        "seat_rule": directory.seat_rule,
        "would_create_seat": report.would_create_seat,
        "would_create_account": report.would_create_account,
        "would_suspend": report.would_suspend,
        "exempt": report.exempt,
        "pending_link": report.pending_link,
        "conflict": report.conflict,
        // The live tokens a setup link made: name, when, which link. No secret, no hash.
        "setup_link_tokens": report.setup_link_tokens.iter().map(|t| json!({
            "id": t.id,
            "label": t.label,
            "created_at": t.created_at,
            "setup_link": t.via_setup_link,
        })).collect::<Vec<_>>(),
        "unknown_seats": {
            "total": report.unknown_seat_total,
            "people": report.unknown_seats.iter().map(|s| json!({
                "user_id": s.user_id,
                "email_masked": super::sso::mask_email(&s.email),
                "exempt": s.exempt,
            })).collect::<Vec<_>>(),
        },
    })
}

/// The dry run (QE6): what a switch would do, written nowhere but the stamp of when and by whom.
/// Changes no seat, account or session.
pub(crate) async fn dry_run(
    state: &AppState,
    conn: &mut lullaby_storage::PgConnection,
    actor: MemberActor,
    org: &lullaby_common::Organization,
    directory: &ScimDirectory,
) -> Result<Value, ApiError> {
    let report = state
        .storage
        .scim()
        .dry_run(org.id, directory.id, directory.seat_rule())
        .await?;
    state
        .storage
        .scim()
        .stamp_dry_run_in(conn, directory.id, actor.id())
        .await?;
    Ok(dry_run_body(&report, directory))
}

/// `409 setup_link_tokens_live` while any live token was made by a setup link. Such a token came
/// from outside the organization and only watched while the directory was `observing`; at the
/// switch (or a resume, or a seat rule change while authoritative) it would gain a seat's
/// authority, and the rows it planted would become accounts. The owner revokes it, or replaces it
/// with a token they made themselves. Read on the switch's transaction, under the directory lock
/// a link's mint also takes.
async fn ensure_no_link_tokens(
    state: &AppState,
    conn: &mut lullaby_storage::PgConnection,
    directory: &ScimDirectory,
) -> Result<(), ApiError> {
    let live = state
        .storage
        .scim()
        .live_link_tokens_in(conn, directory.id)
        .await?;
    if live.is_empty() {
        return Ok(());
    }
    Err(conflict(
        "setup_link_tokens_live",
        "A token made through an IT setup link is still live. Revoke it, or replace it with a token you make yourself, before the directory decides who gets a seat. The dry run lists these tokens",
    ))
}

/// What must hold for the directory to decide who has a seat (the switch to `authoritative`, a
/// resume to it, and a seat rule change while it is): `mapped_groups` has a mapping, and nothing
/// else grants seats (auto-provisioned accounts, auto-join by domain).
async fn ensure_can_decide_seats(
    state: &AppState,
    conn: &mut lullaby_storage::PgConnection,
    org: &lullaby_common::Organization,
    rule: SeatRule,
) -> Result<(), ApiError> {
    let scim = state.storage.scim();
    if rule == SeatRule::MappedGroups && scim.mappings(org.id).await?.is_empty() {
        return Err(conflict(
            "no_mappings",
            "Map at least one group to a role first, or give every person in the directory a seat",
        ));
    }
    if org.settings.auto_provision_users {
        return Err(conflict(
            "auto_provision_enabled",
            "Turn off automatic accounts in the sign-in policy first: the directory decides who gets a seat",
        ));
    }
    if scim.has_jit_domain(org.id).await? {
        return Err(conflict(
            "jit_enabled",
            "Turn off auto-join by email domain first: the directory decides who gets a seat",
        ));
    }
    // The directory skips only owners. Without an owner holding an active seat it could deactivate
    // every person, and nobody could pause, resume or switch it back. An organization made through
    // the internal API can have a nil `owner_id`, so the owner seat must be there.
    if !scim.has_active_exempt_seat(conn, org.id).await? {
        return Err(conflict(
            "no_owner",
            "The organization has no owner with an active seat. Give an owner a seat first: the directory never changes an owner's seat",
        ));
    }
    Ok(())
}

/// The state core: validate the move, then write it on the caller's transaction (the directory row
/// is locked by the caller). An `authoritative` switch also queues every live directory user in the
/// same transaction, so a person with no group and every `pending_create` person reach the worker.
pub(crate) async fn change_state(
    state: &AppState,
    conn: &mut lullaby_storage::PgConnection,
    actor: MemberActor,
    org: &lullaby_common::Organization,
    directory: &ScimDirectory,
    target: DirectoryState,
    seat_rule: Option<SeatRule>,
) -> Result<(ScimDirectory, Moved), ApiError> {
    let scim = state.storage.scim();
    let from = directory.state();
    let rule_now = seat_rule.unwrap_or_else(|| directory.seat_rule());
    let rule_changes = rule_now != directory.seat_rule();
    // A rule change while authoritative moves seats at once, so it meets the guards of the switch
    // (but not its dry run: a dry run is always computed under the current rule, so it cannot
    // cover the new one) and is written only after they hold.
    let reseating = rule_changes && from == DirectoryState::Authoritative && target == from;
    if reseating {
        ensure_no_link_tokens(state, conn, directory).await?;
        ensure_can_decide_seats(state, conn, org, rule_now).await?;
    }
    if rule_changes {
        scim.set_seat_rule_in(conn, directory.id, rule_now).await?;
    }
    let moved = |d: ScimDirectory| {
        let rule = d.seat_rule.clone();
        (
            d,
            Moved {
                from: from.as_str().to_string(),
                to: target.as_str().to_string(),
                seat_rule: rule,
            },
        )
    };
    if target == from {
        let fresh = scim
            .directory_for_update_in(conn, directory.id)
            .await?
            .unwrap_or_else(|| directory.clone());
        if reseating {
            scim.enqueue_all_in(conn, directory.id).await?;
        }
        return Ok(moved(fresh));
    }
    let new = match (from, target) {
        (DirectoryState::Observing, DirectoryState::Authoritative) => {
            // The switch's own preconditions, in the order the owner meets them: tokens an
            // outsider made first (the dry run lists them), then the dry run, then the seats.
            ensure_no_link_tokens(state, conn, directory).await?;
            let fresh_dry_run = directory
                .dry_run_at
                .is_some_and(|at| at > chrono::Utc::now() - Duration::hours(DRY_RUN_VALID_HOURS))
                && seat_rule.is_none_or(|r| r == directory.seat_rule());
            if !fresh_dry_run {
                return Err(conflict(
                    "dry_run_required",
                    "Run the dry run first and look at what the switch would do. It counts for 24 hours",
                ));
            }
            ensure_can_decide_seats(state, conn, org, rule_now).await?;
            let d = scim
                .set_state_in(
                    conn,
                    directory.id,
                    DirectoryState::Authoritative,
                    None,
                    actor.id(),
                )
                .await?;
            scim.enqueue_all_in(conn, directory.id).await?;
            d
        }
        (DirectoryState::Authoritative, DirectoryState::Observing) => {
            scim.set_state_in(
                conn,
                directory.id,
                DirectoryState::Observing,
                None,
                actor.id(),
            )
            .await?
        }
        (DirectoryState::Observing | DirectoryState::Authoritative, DirectoryState::Paused) => {
            scim.set_state_in(
                conn,
                directory.id,
                DirectoryState::Paused,
                Some(from),
                actor.id(),
            )
            .await?
        }
        (DirectoryState::Paused, to) if directory.resume_state.as_deref() == Some(to.as_str()) => {
            // A resume goes back to the state the directory had; an authoritative one queues
            // everyone, as the switch does, for what changed while it was paused.
            if to == DirectoryState::Authoritative {
                ensure_no_link_tokens(state, conn, directory).await?;
                ensure_can_decide_seats(state, conn, org, rule_now).await?;
            }
            let d = scim
                .set_state_in(conn, directory.id, to, None, actor.id())
                .await?;
            if to == DirectoryState::Authoritative {
                scim.enqueue_all_in(conn, directory.id).await?;
            }
            d
        }
        (DirectoryState::Paused, _) => {
            return Err(conflict(
                "resume_to_previous_state",
                "A paused directory resumes to the state it had",
            ))
        }
        _ => {
            return Err(conflict(
                "invalid_state_change",
                "That change is not possible",
            ))
        }
    };
    Ok(moved(new))
}

/// After the commit: the audit event and the owners' alert.
async fn announce(
    state: &AppState,
    headers: &HeaderMap,
    org: &lullaby_common::Organization,
    actor: MemberActor,
    method: Option<&str>,
    moved: Moved,
) {
    super::security_alert::raise(
        state,
        headers,
        Alert {
            kind: AlertKind::DirectoryStateChanged,
            scope: Scope::Org(org),
            user_id: Some(actor.id()),
            method,
            email: true,
            extra: Some(
                json!({ "from": moved.from, "to": moved.to, "seat_rule": moved.seat_rule }),
            ),
            actor: Some(Actor::from(actor).audit()),
        },
    )
    .await;
}

/// Whether the person holds administrative power in the organization by any route: the `admin`
/// role (a row, or the legacy text) or a custom role with an administrative scope.
async fn holds_administrative_power(
    state: &AppState,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<bool, ApiError> {
    let orgs = state.storage.organizations();
    if orgs
        .get_member(org_id, user_id)
        .await?
        .is_some_and(|m| matches!(m.role, lullaby_common::MemberRole::Admin))
    {
        return Ok(true);
    }
    if orgs
        .list_member_roles(org_id, user_id)
        .await?
        .iter()
        .any(|r| r.name == "admin")
    {
        return Ok(true);
    }
    state
        .storage
        .custom_roles()
        .holds_administrative(org_id, user_id)
        .await
        .map_err(ApiError::internal_from)
}

async fn directory_of(state: &AppState, org_id: Uuid) -> Result<ScimDirectory, ApiError> {
    state
        .storage
        .scim()
        .directory_for_org(org_id)
        .await?
        .ok_or_else(|| {
            ApiError::coded(
                StatusCode::NOT_FOUND,
                "directory_not_found",
                "This organization has no directory",
            )
        })
}

/// `POST /organizations/:org_id/directory/dry-run`: an owner (no step-up). `200` with the counts.
pub async fn dry_run_route(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    super::scim_admin::require_enabled(&state)?;
    crate::sso_binding::refuse_current_if_bound()?;
    let org = super::scim_admin::org_of(&state, org_id).await?;
    let actor = require_owner(&state, user_id, &org).await?;
    let directory = directory_of(&state, org_id).await?;
    let mut tx = state.storage.begin().await?;
    let body = dry_run(&state, &mut tx, actor, &org, &directory).await?;
    state
        .storage
        .audit()
        .record_event_in(
            &mut tx,
            &AuditEvent::new(key::DIRECTORY_DRY_RUN)
                .actor(Actor::from(actor).audit())
                .target(AuditTarget::new("scim_directory", directory.id))
                .org(org.id)
                .metadata(json!({
                    "would_create_seat": body["would_create_seat"],
                    "would_create_account": body["would_create_account"],
                    "would_suspend": body["would_suspend"],
                    "unknown_seats": body["unknown_seats"]["total"],
                })),
        )
        .await?;
    tx.commit().await.map_err(ApiError::internal_from)?;
    Ok(Json(body))
}

/// `PUT /organizations/:org_id/directory/state {state?, seat_rule?}`.
pub async fn put_state(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Extension(claims): Extension<Claims>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    Json(request): Json<StateRequest>,
) -> Result<Response, ApiError> {
    super::scim_admin::require_enabled(&state)?;
    crate::sso_binding::refuse_current_if_bound()?;
    let org = super::scim_admin::org_of(&state, org_id).await?;
    let directory = directory_of(&state, org_id).await?;
    let target = match request.state.as_deref() {
        None => directory.state(),
        Some(s) => DirectoryState::parse(s).ok_or_else(|| {
            ApiError::coded(
                StatusCode::BAD_REQUEST,
                "invalid_state",
                "Choose observing, authoritative or paused",
            )
        })?,
    };
    let rule = match request.seat_rule.as_deref() {
        None => None,
        Some(s) => Some(SeatRule::parse(s).ok_or_else(|| {
            ApiError::coded(
                StatusCode::BAD_REQUEST,
                "invalid_seat_rule",
                "Choose mapped_groups or all",
            )
        })?),
    };
    let from = directory.state();
    let rule_changes = rule.is_some_and(|r| r != directory.seat_rule());
    // Who may: everything, an owner. A pause by an administrator who is not an owner is refused
    // below with its own code.
    let pausing = target == DirectoryState::Paused && from != DirectoryState::Paused;
    let actor: MemberActor = if pausing && !rule_changes {
        crate::sso_binding::require_current_org(org_id)?;
        // Only an owner may pause (founder 2 Nov 2026: the directory may deactivate every
        // administrator, as Slack and Okta do). An administrator, however their seat was granted
        // (an `admin` row of either provenance, or a custom role with an administrative scope),
        // could otherwise pause the directory just before it carried out their own removal and so
        // freeze their own offboarding. The code is kept for the clients that already read it.
        match require_owner(&state, user_id, &org).await {
            Ok(owner) => owner,
            Err(refused) => {
                if holds_administrative_power(&state, org_id, user_id).await? {
                    return Err(ApiError::coded(
                        StatusCode::FORBIDDEN,
                        "directory_admin_cannot_pause",
                        "Only an owner can pause the directory",
                    ));
                }
                return Err(refused);
            }
        }
    } else {
        require_owner(&state, user_id, &org).await?
    };
    // The proof is spent only for a move to or from authoritative (not a pause or a resume) and
    // for a seat rule change.
    let proof_needed = rule_changes
        || (from != DirectoryState::Paused
            && target != DirectoryState::Paused
            && target != from
            && (from == DirectoryState::Authoritative || target == DirectoryState::Authoritative));
    let mut tx = state.storage.begin().await?;
    let spent = if proof_needed {
        Some(
            super::step_up::spend_account_proof_for_org_in(
                &state,
                &mut tx,
                &headers,
                user_id,
                session_of(&claims)?,
                AUTHORITY_PURPOSE,
                org_id,
            )
            .await?,
        )
    } else {
        None
    };
    let locked = state
        .storage
        .scim()
        .directory_for_update_in(&mut tx, directory.id)
        .await?
        .ok_or_else(|| ApiError::internal_from("the directory vanished"))?;
    if locked.state() != from {
        return Err(conflict(
            "state_changed",
            "The directory changed while you were working. Reload and try again",
        ));
    }
    let (new, moved) = change_state(&state, &mut tx, actor, &org, &locked, target, rule).await?;
    tx.commit().await.map_err(ApiError::internal_from)?;
    announce(
        &state,
        &headers,
        &org,
        actor,
        spent.as_ref().and_then(|s| s.method.as_deref()),
        moved,
    )
    .await;
    Ok(Json(super::scim_admin::summary(&state, &new).await?).into_response())
}
