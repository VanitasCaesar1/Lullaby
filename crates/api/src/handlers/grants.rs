//! Ending what an account already holds: its sessions, its stored OAuth tokens and its Health
//! refresh tokens. One core serves an administrator's suspension (`admin.rs`) and a directory
//! deactivation (phase E6b), so the two cannot drift apart on what "revoke everything" means.

use treato_common::Result;
use treato_storage::PgConnection;
use uuid::Uuid;

use crate::AppState;

/// What [`revoke_all_grants_in`] ended, for the caller's audit metadata and log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevokedGrants {
    pub tokens_revoked: u64,
    pub health_refresh_spent: u64,
}

/// Delete every session of `user_id`, revoke every stored token and spend every Health refresh
/// token, on the caller's connection. Nothing is written to the audit log here: the caller
/// records its own event, so the right actor and reason are named.
pub async fn revoke_all_grants_in(
    state: &AppState,
    conn: &mut PgConnection,
    user_id: Uuid,
) -> Result<RevokedGrants> {
    state
        .storage
        .sessions()
        .delete_all_for_user_in(conn, user_id)
        .await?;
    // One UPDATE over every unrevoked token of the user (not capped like `get_by_user`).
    let tokens_revoked = state
        .storage
        .tokens()
        .revoke_all_for_user_in(conn, user_id)
        .await?;
    // The Health app keeps its own refresh tokens; spend them too.
    let health_refresh_spent = state
        .storage
        .health()
        .revoke_all_refresh_for_user_in(conn, user_id)
        .await?;
    Ok(RevokedGrants {
        tokens_revoked,
        health_refresh_spent,
    })
}
