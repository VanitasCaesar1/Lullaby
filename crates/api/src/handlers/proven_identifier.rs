//! Who a sign-in code belongs to (security audit 30 Oct 2026).
//!
//! A one-time code (SMS, email, magic link, Treato Health) proves that the person holds an email
//! address or a phone number. It does not prove they own whichever account first *typed* that
//! identifier. Before this module, every code sign-in looked the identifier up with
//! [`find_by_identifier`](treato_storage::CredentialStore::find_by_identifier), which returns any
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
//!    [`reset_unproven`](treato_storage::UserStore::reset_unproven) strips every way back in that its
//!    creator could have set. An account that proved something else (a phone, another address)
//!    belongs to whoever proved that, so its unproven claim is detached instead and the code holder
//!    gets no account here.
//! 3. Every other account's unverified claim to the identifier is detached, so it can never be
//!    found by a later sign-in.
//!
//! A phone may also be held by a **placeholder** a clinic's desk registered (migration 110,
//! `docs/designs/placeholder-identities.md` A4). It holds the number in `placeholder_phone`, so no
//! lookup above finds it; [`settle_proven`] checks it after the verified owner and before the
//! unproven claims, and asks the caller for the person's answer ([`ClaimAnswer`]):
//! - a verified owner holds the number too: the placeholder is **collided** (it loses the number);
//! - not asked yet: nothing changes and the answer is [`Error::ClaimRequired`];
//! - "Yes": the placeholder becomes the number's verified owner, in one transaction;
//! - "No": the placeholder loses the number and the sign-in carries on as if it never had it.
//!
//! After settling, handlers look the identifier up with
//! [`find_verified`](treato_storage::CredentialStore::find_verified) only: an unverified row added
//! between the settle and the lookup must not be found. Every reset, detach and release is an
//! `Identifier.UnprovenClaim.Settled` audit event on the account it took the claim from.

use axum::http::HeaderMap;
use treato_common::audit::{key, AuditActor, AuditEvent, AuditTarget};
use treato_common::{ClaimName, CredentialType, Error, Result, User};
use treato_storage::placeholders::ClaimOutcome;
use uuid::Uuid;

use crate::AppState;

/// The person's answer to "A clinic registered records for <name> with this number. Is this
/// you?" (placeholder identities A4). Read only for phones. `Yes` and `No` name the placeholder
/// whose name was shown (the claim ticket's): an answer for any other placeholder, or for a number
/// no placeholder holds any more, is [`Error::ClaimStale`] and changes nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ClaimAnswer {
    Unasked,
    Yes(Uuid),
    No(Uuid),
}

/// Settle who owns `identifier_normalized` now that a code proved it (see the module docs).
/// `identifier` is the value the legacy column lookup takes (`get_by_email` / `get_by_phone`). An
/// error must fail the sign-in: an unsettled identifier can still resolve to a squatter.
/// [`Error::ClaimRequired`] and [`Error::ClaimStale`] (phones only) change nothing; each phone
/// caller answers them itself.
pub(super) async fn settle_proven(
    state: &AppState,
    headers: &HeaderMap,
    cred_type: CredentialType,
    identifier: &str,
    identifier_normalized: &str,
    claim: ClaimAnswer,
) -> Result<()> {
    let settle = Settle {
        state,
        headers,
        cred_type,
        identifier_normalized,
    };
    let users = state.storage.users();
    let is_phone = cred_type == CredentialType::Phone;
    // An answer is only ever for a phone a placeholder held.
    let answered = is_phone && claim != ClaimAnswer::Unasked;

    // 1. A verified credential decides; a placeholder holding the number too loses it.
    if let Some(cred) = state
        .storage
        .credentials()
        .find_verified(cred_type, identifier_normalized)
        .await?
    {
        if answered {
            return Err(Error::ClaimStale);
        }
        if is_phone {
            settle.collide(identifier).await?;
        }
        return settle.release(Some(cred.user_id)).await;
    }

    // The legacy column: a verified one decides like a credential. An unclaimed placeholder is
    // never taken over or touched through its column (its `placeholder-<id>@treato.local`
    // address): the identifier is treated as owned by nobody, so the caller creates or refuses
    // as for an unknown one. Only "Yes" after a phone code reaches a placeholder.
    let legacy = match cred_type {
        CredentialType::Email => users.get_by_email(identifier).await?,
        CredentialType::Phone => users.get_by_phone(identifier).await?,
        _ => None,
    }
    .filter(|user| !user.is_unclaimed_placeholder());
    if let Some(user) = &legacy {
        let column_proved = match cred_type {
            CredentialType::Email => user.email_verified,
            _ => user.phone_verified,
        };
        if column_proved {
            if answered {
                return Err(Error::ClaimStale);
            }
            if is_phone {
                settle.collide(identifier).await?;
            }
            return settle.claim(user).await;
        }
    }

    // 2. A placeholder a clinic registered with this number: the person's answer decides.
    if is_phone {
        let placeholders = state.storage.placeholders();
        match (placeholders.find_claimable(identifier).await?, claim) {
            (None, ClaimAnswer::Unasked) => {}
            (None, _) => return Err(Error::ClaimStale),
            (Some(found), ClaimAnswer::Unasked) => {
                return Err(Error::ClaimRequired {
                    placeholder_id: found.id,
                    first_name: ClaimName::new(first_name(&found.given_name)),
                });
            }
            (Some(found), ClaimAnswer::Yes(id)) if id == found.id => {
                return settle.claim_placeholder(id, identifier).await;
            }
            (Some(found), ClaimAnswer::No(id)) if id == found.id => {
                if !placeholders.decline(id, identifier).await? {
                    return Err(Error::ClaimStale);
                }
                settle.audit_placeholder(id, "declined").await;
                // Carry on as if the placeholder never held the number.
            }
            (Some(_), _) => return Err(Error::ClaimStale),
        }
    }

    // 3. The legacy column's unproven claim.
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

    // 4. Nobody owns it: no unproven claim survives.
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

    /// A verified owner holds the phone: every placeholder still holding it loses it (`collided`).
    async fn collide(&self, phone: &str) -> Result<()> {
        for id in self.state.storage.placeholders().collide(phone).await? {
            self.audit_placeholder(id, "collided").await;
        }
        Ok(())
    }

    /// "Yes" for placeholder `id` (one transaction, `PlaceholderStore::claim`): it becomes the
    /// phone's verified owner, with an SMS sign-up's provenance; any other account's unproven
    /// claim to the number goes, audited as [`settle_proven`] audits it.
    async fn claim_placeholder(&self, id: Uuid, phone: &str) -> Result<()> {
        let outcome = self
            .state
            .storage
            .placeholders()
            .claim(
                id,
                phone,
                self.identifier_normalized,
                &super::factor_anchor::sms_signup_attachment(),
            )
            .await?;
        let ClaimOutcome::Claimed { detached, released } = outcome else {
            return Err(Error::ClaimStale);
        };
        for user_id in detached {
            self.audit(user_id, "detached").await;
        }
        for user_id in released {
            self.audit(user_id, "released").await;
        }
        tracing::info!(user_id = %id, "a placeholder was claimed by the person who proved its number");
        let mut event = AuditEvent::new(key::USER_PLACEHOLDER_CLAIMED)
            .actor(AuditActor::user(id))
            .target(AuditTarget::new("user", id));
        event.user_id = Some(id);
        let event = super::console_audit::with_request(event, self.headers);
        super::console_audit::record(self.state, event).await;
        Ok(())
    }

    /// Record that placeholder `id` lost its number (`op`: `declined` or `collided`). No number,
    /// no name.
    async fn audit_placeholder(&self, id: Uuid, op: &str) {
        tracing::warn!(user_id = %id, op, "a placeholder lost its number");
        let mut event = AuditEvent::new(key::USER_PLACEHOLDER_DISPUTED)
            .actor(AuditActor::system("proven_identifier"))
            .target(AuditTarget::new("user", id));
        event.user_id = Some(id);
        event.metadata = Some(serde_json::json!({ "op": op }));
        let event = super::console_audit::with_request(event, self.headers);
        super::console_audit::record(self.state, event).await;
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

/// The first name a desk typed (the first word of the given name; empty when it typed none).
fn first_name(given_name: &str) -> String {
    given_name
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_string()
}

/// A phone an account just proved without signing in by it (attach, placeholder identities A7):
/// a placeholder holding the number loses it, audited `collided`. Called once the attach's
/// verified credential is written; an error is logged by the caller and the attach stands.
pub(super) async fn collide_placeholders(
    state: &AppState,
    headers: &HeaderMap,
    phone: &str,
) -> Result<()> {
    Settle {
        state,
        headers,
        cred_type: CredentialType::Phone,
        identifier_normalized: phone,
    }
    .collide(phone)
    .await
}
