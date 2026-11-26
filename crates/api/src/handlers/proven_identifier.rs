//! Who a sign-in code belongs to (security audit 30 Oct 2026).
//!
//! A one-time code (SMS, email, magic link) proves that the person holds an email
//! address or a phone number. It does not prove they own whichever account first *typed* that
//! identifier. Before this module, every code sign-in looked the identifier up with
//! [`find_by_identifier`](lullaby_storage::CredentialStore::find_by_identifier), which returns any
//! row, verified or not, in no fixed order, and then marked that row verified. So anyone could add
//! a victim's address to their own account (`POST /credentials`, `POST /register`), wait for the
//! victim to sign in with a code, and have the victim land in, and prove, the attacker's account.
//!
//! [`settle_proven`] runs in every code sign-in, after the code checks out and before the handler
//! looks the account up. It settles ownership in the database, so the handler's own lookup (a
//! credential row, else the legacy column, else sign-up) can only find the rightful owner:
//! 1. The account holding a **verified** credential for the identifier owns it.
//! 2. Else the legacy `users.email` / `users.phone` column: an account that already proved it
//!    owns it. An account that claims it unproven and has proved **nothing else** is taken over by
//!    the code holder, the first person to prove anything about it, after
//!    [`reset_unproven`](lullaby_storage::UserStore::reset_unproven) strips every way back in that its
//!    creator could have set. An account that proved something else (a phone, another address)
//!    belongs to whoever proved that, so its unproven claim is detached instead and the code holder
//!    gets no account here.
//! 3. Every other account's unverified claim to the identifier is detached, so it can never be
//!    found by a later sign-in.
//!
//! After settling, handlers look the identifier up with
//! [`find_verified`](lullaby_storage::CredentialStore::find_verified) only: an unverified row added
//! between the settle and the lookup must not be found. Every reset, detach and release is an
//! `Identifier.UnprovenClaim.Settled` audit event on the account it took the claim from.

use axum::http::HeaderMap;
use lullaby_common::audit::{key, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::{CredentialType, Result, User};
use uuid::Uuid;

use crate::AppState;

/// Settle who owns `identifier_normalized` now that a code proved it (see the module docs).
/// `identifier` is the value the legacy column lookup takes (`get_by_email` / `get_by_phone`). An
/// error must fail the sign-in: an unsettled identifier can still resolve to a squatter.
pub(super) async fn settle_proven(
    state: &AppState,
    headers: &HeaderMap,
    cred_type: CredentialType,
    identifier: &str,
    identifier_normalized: &str,
) -> Result<()> {
    let settle = Settle {
        state,
        headers,
        cred_type,
        identifier_normalized,
    };
    let users = state.storage.users();

    // 1. A verified credential decides.
    if let Some(cred) = state
        .storage
        .credentials()
        .find_verified(cred_type, identifier_normalized)
        .await?
    {
        return settle.release(Some(cred.user_id)).await;
    }

    // The legacy column: a verified one decides like a credential.
    let legacy = match cred_type {
        CredentialType::Email => users.get_by_email(identifier).await?,
        CredentialType::Phone => users.get_by_phone(identifier).await?,
        _ => None,
    };
    if let Some(user) = &legacy {
        let column_proved = match cred_type {
            CredentialType::Email => user.email_verified,
            _ => user.phone_verified,
        };
        if column_proved {
            return settle.claim(user).await;
        }
    }

    // 2. The legacy column's unproven claim.
    if let Some(mut user) = legacy {
        if !settle.proved_anything_else(&user).await? {
            users.reset_unproven(user.id).await?;
            settle.audit(user.id, "taken_over").await;
            return settle.claim(&user).await;
        }
        match cred_type {
            CredentialType::Email => {
                user.email = released_email(user.id);
                user.email_verified = false;
            }
            _ => {
                user.phone = None;
                user.phone_verified = false;
            }
        }
        users.update(&user).await?;
        settle.audit(user.id, "detached").await;
    }

    // 3. Nobody owns it: no unproven claim survives.
    settle.release(None).await
}

/// Detach every other account's unproven claim to an identifier that `owner` just proved without
/// signing in by it (attaching a phone with a code), audited like [`settle_proven`]. Without this
/// a squatter's unverified row would block the owner's attach.
pub(super) async fn release_unproven_claims(
    state: &AppState,
    headers: &HeaderMap,
    cred_type: CredentialType,
    identifier_normalized: &str,
    owner: Uuid,
) -> Result<()> {
    Settle {
        state,
        headers,
        cred_type,
        identifier_normalized,
    }
    .release(Some(owner))
    .await
}

struct Settle<'a> {
    state: &'a AppState,
    headers: &'a HeaderMap,
    cred_type: CredentialType,
    identifier_normalized: &'a str,
}

impl Settle<'_> {
    /// `user` owns the identifier: drop everyone else's claims and verify its own row if it has
    /// one (without one, the handler's legacy path writes a verified row, as it did before).
    async fn claim(&self, user: &User) -> Result<()> {
        self.release(Some(user.id)).await?;
        let credentials = self.state.storage.credentials();
        let own = credentials
            .list_by_user(user.id)
            .await?
            .into_iter()
            .find(|c| {
                c.credential_type == self.cred_type
                    && c.identifier_normalized == self.identifier_normalized
                    && !c.is_verified
            });
        if let Some(cred) = own {
            credentials.verify(cred.id).await?;
        }
        Ok(())
    }

    /// Detach every other unverified claim to the identifier (all of them when `keep` is none).
    async fn release(&self, keep: Option<Uuid>) -> Result<()> {
        let released = self
            .state
            .storage
            .credentials()
            .release_unproven_claims(self.cred_type, self.identifier_normalized, keep)
            .await?;
        for user_id in released {
            self.audit(user_id, "released").await;
        }
        Ok(())
    }

    /// Whether `user` proved any identifier other than this one: a verified column, or a verified
    /// credential row for something else.
    async fn proved_anything_else(&self, user: &User) -> Result<bool> {
        let other_column = match self.cred_type {
            CredentialType::Email => user.phone_verified,
            _ => user.email_verified,
        };
        if other_column {
            return Ok(true);
        }
        Ok(self
            .state
            .storage
            .credentials()
            .list_by_user(user.id)
            .await?
            .iter()
            .any(|c| {
                c.is_verified
                    && !(c.credential_type == self.cred_type
                        && c.identifier_normalized == self.identifier_normalized)
            }))
    }

    /// Record that `user_id`'s claim was settled (`op`), with the request's address, agent and id.
    /// No identifier value: the event names the account and the kind of identifier only.
    async fn audit(&self, user_id: Uuid, op: &str) {
        tracing::warn!(%user_id, credential_type = %self.cred_type, op, "settled an unproven claim to an identifier a code proved");
        let mut event = AuditEvent::new(key::IDENTIFIER_UNPROVEN_CLAIM_SETTLED)
            .actor(AuditActor::system("proven_identifier"))
            .target(AuditTarget::new("user", user_id));
        event.user_id = Some(user_id);
        event.metadata = Some(serde_json::json!({
            "op": op,
            "credential_type": self.cred_type.to_string(),
        }));
        let event = super::console_audit::with_request(event, self.headers);
        super::console_audit::record(self.state, event).await;
    }
}

/// The address an account keeps once its unproven claim to a real one is detached: unique, and on
/// the reserved `.invalid` domain so no mail ever goes to it.
fn released_email(user_id: Uuid) -> String {
    format!("released-{user_id}@unclaimed.invalid")
}
