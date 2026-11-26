//! The audit rows of directory changes the IdP makes. The actor is the directory (`system`,
//! `scim:<directory id>`), the target the directory user, never a userName, an address or a
//! token. Written after the change commits, except the deactivation and reactivation rows, which
//! share their transaction (QE2; phase E6b).

use lullaby_common::audit::{key, AuditActor, AuditEvent, AuditTarget};
use serde_json::{json, Value};

use crate::scim::middleware::ScimContext;
use crate::AppState;

/// The event for `key` about the directory user `scim_user_id`.
pub fn event(
    ctx: &ScimContext,
    key: &str,
    target_kind: &'static str,
    target_id: uuid::Uuid,
    metadata: Value,
) -> AuditEvent {
    AuditEvent::new(key)
        .actor(AuditActor::system(format!("scim:{}", ctx.directory_id)))
        .target(AuditTarget::new(target_kind, target_id))
        .org(ctx.organization_id)
        .metadata(metadata)
}

/// Record after the caller's commit. A failed write is logged: the change already happened and
/// the IdP must not retry it.
pub async fn record(state: &AppState, event: AuditEvent) {
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(error = %e, "Recording a directory audit event failed");
    }
}

/// The `metadata.change` of a directory seat event: an app cuts the seat's access on
/// [`SEAT_SUSPENDED`] and restores it on [`SEAT_LIFTED`] (its `authhooks` handler); the others are
/// for the log.
pub const SEAT_CREATED: &str = "directory_seat_created";
pub const SEAT_LIFTED: &str = "directory_seat_lifted";
pub const SEAT_SUSPENDED: &str = "directory_seat_suspended";
pub const ROLES_CHANGED: &str = "directory_roles_changed";

/// The one `Organization.Membership.Updated` shape of a directory seat change, for the recompute
/// worker (a group-driven change) and the request that deactivates or reactivates one person.
/// the operator's backend reads exactly this: the actor is the directory, `targets[0]` is the account, and
/// `metadata.change` says what happened.
pub fn seat_event(
    directory_id: uuid::Uuid,
    organization_id: uuid::Uuid,
    account: uuid::Uuid,
    change: &'static str,
) -> AuditEvent {
    AuditEvent::new(key::ORGANIZATION_MEMBERSHIP_UPDATED)
        .actor(AuditActor::system(format!("scim:{directory_id}")))
        .target(AuditTarget::new("user", account))
        .user_id(account)
        .org(organization_id)
        .metadata(json!({ "change": change }))
}
