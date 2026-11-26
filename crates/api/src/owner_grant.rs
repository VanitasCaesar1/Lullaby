//! `lullaby grant-owner <email>`: make the account with this verified email address a console
//! Owner. It is how an operator gets the first Owner of a new deployment (the console's own role
//! route needs an Owner to call it), and how they get back in when no Owner is left.
//!
//! It runs on the server host with the server's own configuration and database, the same trust
//! as running SQL against that database, and nothing reaches it over HTTP. The person signs up
//! first (any sign-in method that proves the address), then the operator runs the command. The
//! promotion goes through [`lullaby_storage::UserStore::change_console_role`], so the console's
//! eligibility rules hold (active, a verified address of its own, not a minor, not waiting for
//! erasure, not managed by an organization), and it is audited as
//! `Admin.User.ConsoleRoleChanged` with the `system` actor `cli`.

use lullaby_common::audit::{key, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::UserRole;
use lullaby_storage::{GuardedWrite, Storage};
use uuid::Uuid;

/// What `grant-owner` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantOutcome {
    /// The account is an Owner now.
    Granted(Uuid),
    /// The account was an Owner already; nothing changed.
    AlreadyOwner(Uuid),
    /// No account has this address.
    NotFound,
    /// The account cannot hold a console role; the reason is safe to print.
    NotEligible(&'static str),
}

impl GrantOutcome {
    /// The line the command prints, and whether it is a success.
    pub fn report(&self) -> (bool, String) {
        match self {
            Self::Granted(id) => (true, format!("account {id} is now an Owner")),
            Self::AlreadyOwner(id) => (true, format!("account {id} is already an Owner")),
            Self::NotFound => (
                false,
                "no account has this email address: sign up first, then run this again".into(),
            ),
            Self::NotEligible(why) => (false, format!("not granted: {why}")),
        }
    }
}

/// Promote the account with `email` to Owner.
pub async fn grant_owner(storage: &Storage, email: &str) -> anyhow::Result<GrantOutcome> {
    let email = email.trim();
    let users = storage.users();
    let Some(user) = users.get_by_email(email).await? else {
        return Ok(GrantOutcome::NotFound);
    };
    if user.role == UserRole::SuperAdmin {
        return Ok(GrantOutcome::AlreadyOwner(user.id));
    }
    let change = users
        .change_console_role(user.id, UserRole::SuperAdmin)
        .await?;
    match change.outcome {
        GuardedWrite::Written => {}
        GuardedWrite::NotFound => return Ok(GrantOutcome::NotFound),
        GuardedWrite::NotEligible(why) => return Ok(GrantOutcome::NotEligible(why)),
        // A promotion never leaves the console without an Owner.
        GuardedWrite::LastOwner => return Ok(GrantOutcome::NotEligible("refused")),
    }
    let from = change.from.unwrap_or(user.role);
    let event = AuditEvent::new(key::ADMIN_USER_CONSOLE_ROLE_CHANGED)
        .actor(AuditActor::system("cli"))
        .target(AuditTarget::new("user", user.id))
        .user_id(user.id)
        .metadata(serde_json::json!({
            "from": from.wire(),
            "to": UserRole::SuperAdmin.wire(),
            "via": "grant-owner",
        }));
    storage.audit().record_event(&event).await?;
    tracing::info!(user_id = %user.id, "Console Owner granted from the command line");
    Ok(GrantOutcome::Granted(user.id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::test_state;
    use lullaby_common::User;
    use lullaby_storage::audit::AuditEventFilter;

    #[test]
    fn every_outcome_prints_a_line_without_the_address() {
        let id = Uuid::new_v4();
        assert!(GrantOutcome::Granted(id).report().0);
        assert!(GrantOutcome::AlreadyOwner(id).report().0);
        assert!(!GrantOutcome::NotFound.report().0);
        let (ok, line) = GrantOutcome::NotEligible("The account is not active").report();
        assert!(!ok);
        assert!(line.contains("not active"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn grants_a_verified_account_once_and_refuses_the_rest() {
        // DB-backed.
        if crate::test_support::test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let storage = &state.storage;

        let mut user = User::new(
            format!("owner-{}@example.invalid", Uuid::new_v4()),
            String::new(),
        );
        user.email_verified = true;
        storage.users().create(&user).await.unwrap();
        let mut unverified = User::new(
            format!("unverified-{}@example.invalid", Uuid::new_v4()),
            String::new(),
        );
        unverified.email_verified = false;
        storage.users().create(&unverified).await.unwrap();

        // Unknown address, unverified address: nothing changes.
        assert_eq!(
            grant_owner(storage, "nobody-here@example.invalid")
                .await
                .unwrap(),
            GrantOutcome::NotFound
        );
        assert!(matches!(
            grant_owner(storage, &unverified.email).await.unwrap(),
            GrantOutcome::NotEligible(_)
        ));
        let still = storage.users().get(unverified.id).await.unwrap().unwrap();
        assert_eq!(still.role, UserRole::User);

        // The verified account becomes an Owner (the address is matched case-insensitively),
        // once, and the change is audited with the `system` actor.
        let shouted = format!("  {}  ", user.email.to_uppercase());
        assert_eq!(
            grant_owner(storage, &shouted).await.unwrap(),
            GrantOutcome::Granted(user.id)
        );
        assert_eq!(
            grant_owner(storage, &user.email).await.unwrap(),
            GrantOutcome::AlreadyOwner(user.id)
        );
        let promoted = storage.users().get(user.id).await.unwrap().unwrap();
        assert_eq!(promoted.role, UserRole::SuperAdmin);
        let page = storage
            .audit()
            .list_events(&AuditEventFilter {
                key_prefix: Some(key::ADMIN_USER_CONSOLE_ROLE_CHANGED.to_string()),
                target_id: Some(user.id.to_string()),
                ..AuditEventFilter::default()
            })
            .await
            .unwrap();
        assert_eq!(page.events.len(), 1, "one audit row for one change");

        // Leave no extra Owner behind in the shared test database.
        storage
            .users()
            .set_role(user.id, UserRole::User)
            .await
            .unwrap();
    }
}
