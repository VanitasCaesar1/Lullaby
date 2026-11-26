//! A directory deactivates or reactivates a person (enterprise SSO phase E, E6): what happens to
//! their seat, their sessions and their account, in the one transaction of the request.
//!
//! **The account rule (Q1, [`AccountReach`])**: a person the directory deactivates always loses
//! their seat in this organization and their sessions that came through or are bound to it. Their
//! *account* is suspended (and every session, token and Health refresh token ends) only when it is
//! managed by this organization, has no active seat anywhere else, has no phone credential and has
//! no live Health session or Health consent: nothing else can reach the person through another
//! door. Any miss leaves the account active and only the seat suspended.
//!
//! **Authority**: an administrator's suspension is never relabelled and never lifted (B2): the
//! directory's account suspension is `INSERT ... ON CONFLICT DO NOTHING` and only when the account
//! is active, and the lift deletes only a `directory` row of this organization. A suspended
//! account with no row counts as administrator-suspended. An exempt person (an owner)
//! is not touched at all; the owners are told.
//!
//! **Telling backendgo**: when the call changes the seat (suspends or lifts the directory's own
//! suspension) it also records `Organization.Membership.Updated` with the shape the recompute
//! worker sends for a group-driven seat change (`scim::audit::seat_event`), so a one-person
//! deactivation reaches backendgo's clinic access the same way. Nothing is recorded when no seat
//! changed. The hook is dispatched by the caller after the commit (QE2).

use serde_json::json;
use treato_common::audit::{key, AuditActor, AuditEvent, AuditTarget};
use treato_storage::scim::{ReachFacts, SeatRule};
use treato_storage::{PendingHook, PgConnection};
use uuid::Uuid;

use crate::error::ApiError;
use crate::scim::audit as scim_audit;
use crate::AppState;

const SUSPENSION_REASON: &str = "Deactivated by your organization's directory";

/// The facts of the account rule, as a pure value.
pub type AccountReach = ReachFacts;

/// Whether the deactivation may suspend the person's account (all four must hold).
pub fn suspends_account(reach: &AccountReach) -> bool {
    reach.managed_by_this_org
        && !reach.other_active_seat
        && !reach.has_phone
        && !reach.health_session_or_consent
}

/// What a deactivation did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deactivated {
    /// The person is exempt: nothing was changed and the owners should be told.
    pub exempt: bool,
    pub seat_suspended: bool,
    pub account_suspended: bool,
    pub sessions_ended: u64,
}

/// The audit row, a private helper: the actor is the directory, the target the directory user.
fn event(
    key: &'static str,
    directory_id: Uuid,
    org_id: Uuid,
    scim_user_id: Uuid,
    metadata: serde_json::Value,
) -> AuditEvent {
    AuditEvent::new(key)
        .actor(AuditActor::system(format!("scim:{directory_id}")))
        .target(AuditTarget::new("scim_user", scim_user_id))
        .org(org_id)
        .metadata(metadata)
}

/// Deactivate `user_id` for `org_id` on the caller's transaction. The audit row is the **last
/// statement**, so its chain lock lasts the shortest time; the pending hooks (only the seat event
/// fires one) come back for the caller to dispatch after the commit.
pub async fn deactivate_in(
    state: &AppState,
    conn: &mut PgConnection,
    directory_id: Uuid,
    org_id: Uuid,
    scim_user_id: Uuid,
    user_id: Uuid,
) -> Result<(Deactivated, Vec<PendingHook>), ApiError> {
    let scim = state.storage.scim();
    // Read on this transaction, after the organization and seat rows are locked: an ownership
    // change in flight is waited for, and the answer holds until the commit.
    if scim.is_exempt_locked_in(conn, org_id, user_id).await? {
        return Ok((
            Deactivated {
                exempt: true,
                seat_suspended: false,
                account_suspended: false,
                sessions_ended: 0,
            },
            Vec::new(),
        ));
    }
    let seat_suspended = scim.suspend_seat_in(conn, org_id, user_id).await?;
    finish_deactivation_in(
        state,
        conn,
        directory_id,
        org_id,
        scim_user_id,
        user_id,
        seat_suspended,
    )
    .await
}

/// What a deactivation does after the seat decision: end the organization's sessions, suspend the
/// account under the Q1 rule, and record the directory's row and (only when `seat_suspended`) the
/// one backendgo acts on, last. [`deactivate_in`] calls it after suspending the seat, and so does
/// the recompute worker for a person the directory deactivated or deleted while they were exempt
/// (an owner) and who is not any more: the request path never ran for them, and the seat alone
/// leaves their sessions and account alive. The caller has checked the exemption and locked the
/// seat (`is_exempt_locked_in`).
pub async fn finish_deactivation_in(
    state: &AppState,
    conn: &mut PgConnection,
    directory_id: Uuid,
    org_id: Uuid,
    scim_user_id: Uuid,
    user_id: Uuid,
    seat_suspended: bool,
) -> Result<(Deactivated, Vec<PendingHook>), ApiError> {
    let scim = state.storage.scim();
    let mut sessions_ended = state
        .storage
        .sso_links()
        .end_org_sessions_in(conn, user_id, org_id)
        .await?;
    let reach = scim.account_reach(org_id, user_id).await?;
    let mut account_suspended = false;
    if suspends_account(&reach)
        && state
            .storage
            .user_admin()
            .suspend_for_directory_in(conn, user_id, org_id, SUSPENSION_REASON)
            .await?
    {
        account_suspended = true;
        super::grants::revoke_all_grants_in(state, conn, user_id).await?;
        sessions_ended = sessions_ended.max(1);
    }
    let mut pending: Vec<PendingHook> = Vec::new();
    // The row for the directory's own log (event only: no hook) ...
    pending.extend(
        state
            .storage
            .audit()
            .record_event_in(
                conn,
                &event(
                    key::DIRECTORY_USER_DEACTIVATED,
                    directory_id,
                    org_id,
                    scim_user_id,
                    json!({ "account_suspended": account_suspended, "seat_suspended": seat_suspended }),
                ),
            )
            .await?,
    );
    // ... and, only when this call took the seat, the one backendgo acts on. It is the last
    // statement before the commit.
    if seat_suspended {
        pending.extend(
            state
                .storage
                .audit()
                .record_event_in(
                    conn,
                    &scim_audit::seat_event(
                        directory_id,
                        org_id,
                        user_id,
                        scim_audit::SEAT_SUSPENDED,
                    ),
                )
                .await?,
        );
    }
    Ok((
        Deactivated {
            exempt: false,
            seat_suspended,
            account_suspended,
            sessions_ended,
        },
        pending,
    ))
}

/// What a reactivation did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reactivated {
    pub seat_lifted: bool,
    pub account_lifted: bool,
}

/// Reactivate `user_id` for `org_id` on the caller's transaction: lift only a seat suspension the
/// directory made (and only when its seat rule gives the person a seat), and an account suspension
/// this organization's directory made; an administrator's of either kind stays.
pub async fn reactivate_in(
    state: &AppState,
    conn: &mut PgConnection,
    directory_id: Uuid,
    org_id: Uuid,
    scim_user_id: Uuid,
    user_id: Uuid,
) -> Result<(Reactivated, Vec<PendingHook>), ApiError> {
    let scim = state.storage.scim();
    // Lift the directory's suspension only when its seat rule gives this person a seat, decided
    // here on the request's transaction (M1, 3 Nov 2026). Under `mapped_groups` somebody in no
    // mapped group stays suspended and the worker, to whom the request queued the person, decides:
    // lifting here would restore clinic access (backendgo acts on the hook) until it re-suspends.
    let wanted = match scim.seat_rule_in(conn, directory_id).await? {
        Some(SeatRule::All) => true,
        Some(SeatRule::MappedGroups) => {
            scim.in_mapped_group(conn, org_id, directory_id, scim_user_id)
                .await?
        }
        None => false,
    };
    let seat_lifted = wanted && scim.lift_seat_suspension_in(conn, org_id, user_id).await?;
    let account_lifted = state
        .storage
        .user_admin()
        .lift_directory_suspension_in(conn, user_id, org_id)
        .await?;
    let mut pending: Vec<PendingHook> = Vec::new();
    pending.extend(
        state
            .storage
            .audit()
            .record_event_in(
                conn,
                &event(
                    key::DIRECTORY_USER_REACTIVATED,
                    directory_id,
                    org_id,
                    scim_user_id,
                    json!({ "account_lifted": account_lifted, "seat_lifted": seat_lifted }),
                ),
            )
            .await?,
    );
    if seat_lifted {
        pending.extend(
            state
                .storage
                .audit()
                .record_event_in(
                    conn,
                    &scim_audit::seat_event(directory_id, org_id, user_id, scim_audit::SEAT_LIFTED),
                )
                .await?,
        );
    }
    Ok((
        Reactivated {
            seat_lifted,
            account_lifted,
        },
        pending,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reach(managed: bool, other: bool, phone: bool, health: bool) -> AccountReach {
        AccountReach {
            managed_by_this_org: managed,
            other_active_seat: other,
            has_phone: phone,
            health_session_or_consent: health,
        }
    }

    #[test]
    fn the_account_is_suspended_only_when_nothing_else_can_reach_the_person() {
        assert!(suspends_account(&reach(true, false, false, false)));
        // Each miss alone keeps the account active.
        assert!(
            !suspends_account(&reach(false, false, false, false)),
            "not managed here"
        );
        assert!(
            !suspends_account(&reach(true, true, false, false)),
            "another active seat"
        );
        assert!(
            !suspends_account(&reach(true, false, true, false)),
            "a phone credential"
        );
        assert!(
            !suspends_account(&reach(true, false, false, true)),
            "a Health session or consent"
        );
        for bits in 0..16u8 {
            let r = reach(bits & 1 != 0, bits & 2 != 0, bits & 4 != 0, bits & 8 != 0);
            assert_eq!(suspends_account(&r), bits == 1, "{bits:04b}");
        }
    }
}
