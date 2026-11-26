//! Which Treato account a directory user may belong to (design §E.5). The rules, in order:
//!
//! 1. No work address, or one outside the organization's **approved** domains: `unlinked`. It gets
//!    no seat and no account, for good (until the address changes).
//! 2. One account that this organization already manages (an SSO sign-in created it): the directory
//!    user holds it. `linked` when it also has an SSO link here, else `created`.
//! 3. One account that holds the address **verified** (by `users.email` or by any verified email
//!    credential): if it already has an SSO link in this organization, that link was proved when it
//!    was made and the directory user holds it: `linked`. Otherwise `pending_link`: nothing is
//!    linked, the person proves the account at their first SSO sign-in (phase A's proof), and only
//!    then does the directory user hold it. A link in another organization proves nothing here.
//! 4. One account that holds the address **unverified**, or several accounts: `conflict`.
//! 5. No account: an `authoritative` directory creates a managed account (`created`); an
//!    `observing` one stores the directory user as `pending_create` and creates nothing (QE3).
//!
//! A phone number never matches, and SCIM never edits the credentials of an account it did not
//! create.

use treato_auth_core::domain_verification::normalize_domain;
use treato_storage::scim::DirectoryState;
use uuid::Uuid;

use crate::scim::errors::ScimError;
use crate::AppState;

/// What matching decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Unlinked,
    Conflict,
    PendingLink,
    PendingCreate,
    /// Create a managed account for the address (an `authoritative` directory).
    CreateAccount,
    /// An account this organization manages, or one that holds the address verified and already
    /// has an SSO link here (a proved link); `linked` says it has an SSO link here.
    Owned {
        user_id: Uuid,
        linked: bool,
    },
}

impl Outcome {
    /// The `scim_users.link_state` it stores.
    pub fn link_state(self) -> &'static str {
        match self {
            Self::Unlinked => "unlinked",
            Self::Conflict => "conflict",
            Self::PendingLink => "pending_link",
            Self::PendingCreate => "pending_create",
            Self::CreateAccount => "created",
            Self::Owned { linked: true, .. } => "linked",
            Self::Owned { linked: false, .. } => "created",
        }
    }
}

fn storage_failure(e: impl std::fmt::Display) -> ScimError {
    tracing::error!(error = %e, "SCIM matching failed in storage");
    ScimError::internal()
}

/// Match a work address against the accounts of `org_id`'s world.
pub async fn decide(
    state: &AppState,
    org_id: Uuid,
    directory: DirectoryState,
    work_email: Option<&str>,
) -> Result<Outcome, ScimError> {
    let Some(email) = work_email else {
        return Ok(Outcome::Unlinked);
    };
    let Some(domain) = email
        .rsplit('@')
        .next()
        .and_then(|d| normalize_domain(d).ok())
    else {
        return Ok(Outcome::Unlinked);
    };
    let approved = state
        .storage
        .organizations()
        .approved_domains(org_id)
        .await
        .map_err(storage_failure)?;
    if !approved.contains(&domain) {
        return Ok(Outcome::Unlinked);
    }
    let accounts = state
        .storage
        .credentials()
        .find_accounts_by_email(email)
        .await
        .map_err(storage_failure)?;
    match accounts.as_slice() {
        [] => Ok(match directory {
            DirectoryState::Authoritative => Outcome::CreateAccount,
            _ => Outcome::PendingCreate,
        }),
        [account] => {
            let managed_here = state
                .storage
                .users()
                .managed_by_org(account.user_id)
                .await
                .map_err(storage_failure)?
                == Some(org_id);
            if managed_here {
                let linked = state
                    .storage
                    .sso_links()
                    .has_link_in_org(org_id, account.user_id)
                    .await
                    .map_err(storage_failure)?;
                return Ok(Outcome::Owned {
                    user_id: account.user_id,
                    linked,
                });
            }
            if !account.verified {
                return Ok(Outcome::Conflict);
            }
            // A verified holder that already signed in through this organization's SSO proved the
            // account then: there is nothing left to prove, and a `pending_link` row would never
            // be settled (the proof path is not walked by someone already linked).
            let linked_here = state
                .storage
                .sso_links()
                .has_link_in_org(org_id, account.user_id)
                .await
                .map_err(storage_failure)?;
            Ok(if linked_here {
                Outcome::Owned {
                    user_id: account.user_id,
                    linked: true,
                }
            } else {
                Outcome::PendingLink
            })
        }
        _ => Ok(Outcome::Conflict),
    }
}
