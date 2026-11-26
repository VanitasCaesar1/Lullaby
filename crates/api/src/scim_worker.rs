//! The directory recompute worker (enterprise SSO phase E, E7b), after `authz_sync`.
//!
//! Every change to a directory person or group queues one coalesced row in `scim_recompute_queue`
//! (at most one pending row per person). The worker claims due rows of **authoritative**
//! directories only (`FOR UPDATE SKIP LOCKED`, a 300 s lease for a worker that died; an
//! `observing` or `paused` directory's rows wait unchanged and run on resume), and recomputes each
//! person in a transaction of their own: a person whose account the directory holds gets their
//! seat made, lifted or suspended by the directory's rule; a person nobody holds yet
//! (`pending_create`) is matched again and, when no account holds the address, gets a managed
//! account. An exempt person (an owner) is skipped; one who stops being exempt is queued again by
//! the triggers of migration 099 (an `owner` row dropped, `owner_id` changed; 098 queues everyone
//! at the deploy). A person the directory deleted while exempt is recomputed through their deleted
//! row, as a person it no longer lists: the seat is suspended and the deactivation is carried out
//! as the request would have (sessions, account, the one hook).
//!
//! A failed recompute is retried on the webhook schedule (60 s, 5 min, 30 min, 2 h, 6 h, 24 h), then
//! marked `failed` and the owners are alerted once per directory per tick; the daily pass puts each
//! failed person back as a fresh pending row. Only the first retry fits the five-minute target for a
//! group-driven seat loss; a deactivation is applied in the request itself and does not wait here.

use std::time::Duration;

use chrono::{DateTime, Utc};
use lullaby_common::audit::AuditActor;
use lullaby_common::webhook::retry_delay;
use lullaby_storage::scim::{DirectoryState, QueueRow, SeatRule, SeatSync};
use uuid::Uuid;

use crate::handlers::security_alert::{self, Alert, AlertKind, Scope};
use crate::scim::audit as scim_audit;
use crate::scim::matching::{self, Outcome};
use crate::AppState;

/// Rows claimed in one tick.
pub const BATCH: i64 = 100;
/// Seconds between ticks.
const TICK_SECS: u64 = 10;
/// Seconds between the daily passes.
const DAY_SECS: u64 = 86_400;

/// What one tick did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Tick {
    pub claimed: usize,
    pub done: usize,
    pub retried: usize,
    pub failed: usize,
}

/// Run the worker for the life of the process, whether or not the OpenFGA mirror is on.
pub fn spawn_worker(state: AppState) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(TICK_SECS));
        let mut last_daily = Utc::now() - chrono::Duration::seconds(DAY_SECS as i64);
        loop {
            interval.tick().await;
            if !state.config.security.scim_enabled {
                continue;
            }
            let now = Utc::now();
            run_once(&state, now, None).await;
            if (now - last_daily).num_seconds() >= DAY_SECS as i64 {
                last_daily = now;
                match state.storage.scim().requeue_failed().await {
                    Ok(0) => {}
                    Ok(n) => {
                        tracing::info!(users = n, "Directory sync: failed recomputes put back")
                    }
                    Err(e) => tracing::error!(error = %e, "Directory sync: the daily pass failed"),
                }
            }
        }
    });
}

/// Claim and run one batch at `now`.
/// `only_directory` limits the batch to one directory (the loop passes `None`).
pub async fn run_once(state: &AppState, now: DateTime<Utc>, only_directory: Option<Uuid>) -> Tick {
    let scim = state.storage.scim();
    let rows = match scim.claim_due(now, BATCH, only_directory).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!(error = %e, "Directory sync: claiming rows failed");
            return Tick::default();
        }
    };
    let mut tick = Tick {
        claimed: rows.len(),
        ..Tick::default()
    };
    let mut failed_directories: Vec<Uuid> = Vec::new();
    for row in rows {
        match recompute(state, &row).await {
            Ok(()) => {
                if scim.mark_done(row.id).await.is_ok() {
                    tick.done += 1;
                }
            }
            Err(error) => {
                tracing::warn!(queue_id = row.id, attempts = row.attempts, %error, "Directory sync: a recompute failed");
                let jitter = 0.5;
                match retry_delay(row.attempts, jitter) {
                    Some(delay) => {
                        if scim.mark_retry(row.id, &error, now + delay).await.is_ok() {
                            tick.retried += 1;
                        }
                    }
                    None => {
                        if scim.mark_failed(row.id, &error).await.is_ok() {
                            tick.failed += 1;
                            if !failed_directories.contains(&row.directory_id) {
                                failed_directories.push(row.directory_id);
                            }
                        }
                    }
                }
            }
        }
    }
    for directory_id in failed_directories {
        alert_owners(state, directory_id).await;
    }
    tick
}

async fn alert_owners(state: &AppState, directory_id: Uuid) {
    let scim = state.storage.scim();
    let Ok(Some(directory)) = scim.directory(directory_id).await else {
        return;
    };
    let Ok(Some(org)) = state
        .storage
        .organizations()
        .get_organization(directory.organization_id)
        .await
    else {
        return;
    };
    let waiting = scim.failed_count(directory_id).await.unwrap_or(0);
    security_alert::raise(
        state,
        &axum::http::HeaderMap::new(),
        Alert {
            kind: AlertKind::DirectorySyncFailed,
            scope: Scope::Org(&org),
            user_id: None,
            method: None,
            email: true,
            extra: Some(serde_json::json!({ "count": waiting })),
            actor: Some(AuditActor::system(format!("scim:{directory_id}"))),
        },
    )
    .await;
}

/// [`recompute`] for a test that claimed a row by hand.
#[cfg(test)]
pub(crate) async fn recompute_for_tests(state: &AppState, row: &QueueRow) -> Result<(), String> {
    recompute(state, row).await
}

/// Recompute one person in a transaction of their own. Lock order: the directory user's row, then
/// their seat's.
async fn recompute(state: &AppState, row: &QueueRow) -> Result<(), String> {
    let fail = |e: &dyn std::fmt::Display| e.to_string();
    let scim = state.storage.scim();
    let Some(directory) = scim
        .directory(row.directory_id)
        .await
        .map_err(|e| fail(&e))?
    else {
        return Ok(());
    };
    // Paused or switched back to observing since the claim: nothing to do now; the switch queues
    // everyone again.
    if directory.state() != DirectoryState::Authoritative {
        return Ok(());
    }
    let org_id = directory.organization_id;
    let mut tx = state.storage.begin().await.map_err(|e| fail(&e))?;
    // The row may be soft-deleted: a person the directory DELETEd while exempt (an owner) kept the
    // seat and has no live row, and is queued through the deleted one when they stop being exempt.
    let Some(person) = scim
        .user_any_for_update_in(&mut tx, directory.id, row.scim_user_id)
        .await
        .map_err(|e| fail(&e))?
    else {
        return Ok(());
    };
    let deleted = person.deleted_at.is_some();
    let mut account = match person.link_state.as_str() {
        "created" | "linked" => person.user_id,
        _ => None,
    };
    // A live row of the directory holding the same account (the person was listed again) decides
    // for them; the deleted one has nothing to add.
    if let (true, Some(held)) = (deleted, account) {
        if scim
            .live_user_holds_account_in(&mut tx, directory.id, held)
            .await
            .map_err(|e| fail(&e))?
        {
            return Ok(());
        }
    }
    if !deleted
        && matches!(
            person.link_state.as_str(),
            "pending_create" | "pending_link"
        )
        && person.user_id.is_none()
    {
        // The person was stored while the directory only observed, or waits for a proof that an
        // SSO link made since may have given: match them again now.
        if let Some(email) = &person.work_email {
            scim.lock_email_in(&mut tx, email)
                .await
                .map_err(|e| fail(&e))?;
        }
        let outcome = matching::decide(
            state,
            org_id,
            DirectoryState::Authoritative,
            person.work_email.as_deref(),
        )
        .await
        .map_err(|_| "matching failed".to_string())?;
        let resolved = crate::scim::users::resolve(
            state,
            &mut tx,
            org_id,
            outcome,
            person.work_email.as_deref(),
            person.display_name.as_deref(),
        )
        .await
        .map_err(|_| "creating the account failed".to_string())?;
        let (user_id, link_state) = match scim
            .set_link_in(
                &mut tx,
                directory.id,
                person.id,
                resolved.user_id,
                resolved.link_state,
            )
            .await
        {
            Ok(_) => (resolved.user_id, resolved.link_state),
            // Another live person of the directory holds that account: a conflict, holding none.
            Err(lullaby_storage::scim::UserWriteError::AccountTaken) => {
                scim.set_link_in(&mut tx, directory.id, person.id, None, "conflict")
                    .await
                    .map_err(|e| fail(&e))?;
                (None, "conflict")
            }
            Err(e) => return Err(fail(&e)),
        };
        if matches!(outcome, Outcome::CreateAccount | Outcome::Owned { .. }) {
            account = user_id;
        }
        let _ = link_state;
    }

    let mut pending: Vec<lullaby_storage::PendingHook> = Vec::new();
    if let Some(account) = account {
        // On this transaction, after the organization and seat rows are locked (see the helper).
        if !scim
            .is_exempt_locked_in(&mut tx, org_id, account)
            .await
            .map_err(|e| fail(&e))?
        {
            // A person the directory no longer lists holds no seat from it.
            let wanted = !deleted
                && person.active
                && match directory.seat_rule() {
                    SeatRule::All => true,
                    SeatRule::MappedGroups => scim
                        .in_mapped_group(&mut tx, org_id, directory.id, person.id)
                        .await
                        .map_err(|e| fail(&e))?,
                };
            let change = scim
                .sync_seat_in(&mut tx, org_id, account, wanted)
                .await
                .map_err(|e| fail(&e))?;
            // The roles the person's groups give: `idp` rows only, none for a seat the directory
            // does not want, and none touched on a seat an administrator suspended.
            let admin_suspended = scim
                .seat_state(&mut tx, org_id, account)
                .await
                .map_err(|e| fail(&e))?
                .is_some_and(|(status, source)| {
                    status == "suspended" && source.as_deref() != Some("directory")
                });
            let roles_changed = if admin_suspended {
                false
            } else {
                let desired = if wanted {
                    scim.desired_role_ids_in(&mut tx, org_id, directory.id, person.id)
                        .await
                        .map_err(|e| fail(&e))?
                } else {
                    Vec::new()
                };
                // A seat that does not exist (the directory does not want one) has no rows to sync.
                scim.seat_state(&mut tx, org_id, account)
                    .await
                    .map_err(|e| fail(&e))?
                    .is_some()
                    && scim
                        .sync_idp_roles_in(&mut tx, org_id, account, &desired)
                        .await
                        .map_err(|e| fail(&e))?
            };
            // A seat taken from a person the directory lists as inactive, or no longer lists, is
            // a deactivation: do all of it, as the request path does (sessions, the account under
            // Q1, the directory's row and the one hook). They reach the worker this way when they
            // were exempt as the request came (an owner) and are not any more. The seat is
            // suspended only once, so a person looked at again records and sends nothing.
            if change == SeatSync::Suspended && (deleted || !person.active) {
                let (_, hooks) = crate::handlers::scim_deactivate::finish_deactivation_in(
                    state,
                    &mut tx,
                    directory.id,
                    org_id,
                    person.id,
                    account,
                    true,
                )
                .await
                .map_err(|e| fail(&e.message()))?;
                pending = hooks;
            } else if change != SeatSync::Unchanged || roles_changed {
                let label = match change {
                    SeatSync::Created => scim_audit::SEAT_CREATED,
                    SeatSync::Lifted => scim_audit::SEAT_LIFTED,
                    SeatSync::Suspended => scim_audit::SEAT_SUSPENDED,
                    SeatSync::Unchanged => scim_audit::ROLES_CHANGED,
                };
                // The audit row is the last statement of the transaction.
                pending.extend(
                    state
                        .storage
                        .audit()
                        .record_event_in(
                            &mut tx,
                            &scim_audit::seat_event(directory.id, org_id, account, label),
                        )
                        .await
                        .map_err(|e| fail(&e))?,
                );
            }
        }
    }
    tx.commit().await.map_err(|e| fail(&e))?;
    for hook in pending {
        state.storage.audit().dispatch_pending(hook).await;
    }
    Ok(())
}
