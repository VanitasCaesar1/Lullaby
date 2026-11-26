//! The SSO sign-in in three steps (design §A.3): `resolve` reads what the decision needs,
//! `decide` is a pure function of it, `commit` writes. SAML and OIDC both end in [`sign_in`].
//!
//! The sign-in finds the account by its SSO link (§A.4, table `sso_links`), or by address when
//! there is none. An existing account with no link needs a proof of the account (§A.11): the
//! sign-in leaves a pending link and sends the browser to the confirm page
//! (`sso_link::pending_redirect`), and the proof (`sso_link`) finishes it. A sign-in ends in a
//! session bound to the organization (§A.5) and a one-time handoff for the browser to pick it up
//! (§A.1), never in an authorization code.

use chrono::{Duration, Utc};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use treato_auth_core::domain_verification::normalize_domain;
use treato_common::{
    Credential, MemberStatus, Organization, OrganizationMember, Session, SessionAssurance,
    SessionLifetime, SsoConfig, SsoIdentity, User, UserStatus,
};
use treato_storage::{
    AccountMatch, Initiated, LinkedVia, SsoHandoff, SsoLink, SsoLinkPending, PENDING_TTL_SECS,
};

use super::sso::{generate_token, SignedIn};
use crate::error::ApiError;
use crate::AppState;

/// Which IdP and which person at it a sign-in is (design §A.4): the link's lookup key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LinkKey {
    /// `saml|<idp entity id>|attr:<attribute>`, `saml|<idp entity id>|nameid` or
    /// `oidc|<issuer>|<client id>`.
    pub idp_key: String,
    pub subject: String,
    /// The configured NameID format, set only when `subject` is the SAML NameID: the one subject
    /// an IdP may hand to somebody else.
    pub name_id_format: Option<&'static str>,
}

impl LinkKey {
    /// `<kind>|<first>|<second>`, or `None` when a part holds `|`: two different keys would be
    /// one string. Such a connection cannot sign anyone in.
    pub fn idp_key(kind: &str, first: &str, second: &str) -> Option<String> {
        let clean = |part: &str| !part.contains('|');
        (clean(first) && clean(second)).then(|| format!("{kind}|{first}|{second}"))
    }
}

/// NameID formats an IdP may reassign to another person, so a link made under one is trusted
/// only while the asserted address is still the linked account's (§A.4).
const REASSIGNABLE_NAME_ID_FORMATS: [&str; 2] = ["emailAddress", "unspecified"];

/// What `decide` looks at.
pub(super) struct Resolution {
    pub identity: SsoIdentity,
    pub key: LinkKey,
    /// What the IdP said about the address (SAML: always `true`).
    pub email_verified: bool,
    /// The IdP says the person used more than one factor (design §A.6).
    pub idp_mfa: bool,
    /// The e-mail address's domain, as `normalize_domain` gives it; `None` when it is not one an
    /// organization can own.
    pub email_domain: Option<String>,
    /// The organization's verified domains (trimmed, lower case). Empty when a link made the
    /// domain gate unnecessary.
    pub verified_domains: Vec<String>,
    /// The accounts that hold the asserted address, from both places it is kept.
    pub accounts: Vec<AccountMatch>,
    /// The link for `key`, with what the decision needs of its account.
    pub link: Option<LinkedAccount>,
    /// What the organization's directory (SCIM) says about this person; `None` while directory
    /// sync is off or the organization has none.
    pub directory: Option<DirectoryFacts>,
}

/// What the directory says about the person signing in (phase E).
pub(super) struct DirectoryFacts {
    /// The directory is the source of truth (`authoritative`); `observing` and `paused` change no
    /// decision.
    pub authoritative: bool,
    /// The directory user for this person: by their account when they have a link, by the asserted
    /// work address on a first sign-in.
    pub person: Option<DirectoryPerson>,
    /// The person is exempt from the directory (an owner): the directory's rules
    /// never apply to them.
    pub exempt: bool,
    /// The person's seat is suspended and the directory suspended it.
    pub seat_suspended_by_directory: bool,
}

impl DirectoryFacts {
    /// The directory rules apply to this person.
    fn governs(&self) -> bool {
        self.authoritative && !self.exempt
    }

    /// The directory lists this person as active and has not made their seat: a proof that just
    /// linked their account should keep the link (the worker makes the seat) and only the sign-in
    /// waits.
    pub fn awaiting_seat(&self) -> bool {
        self.governs()
            && !self.seat_suspended_by_directory
            && self.person.as_ref().is_some_and(|p| p.active)
    }

    /// Rules the authoritative directory adds before the account and seat rules: a person it does
    /// not know is not provisioned; a deactivated one, or one whose seat the directory suspended,
    /// is deprovisioned.
    fn refusal(&self) -> Option<Refusal> {
        if !self.governs() {
            return None;
        }
        match &self.person {
            None => Some(NOT_PROVISIONED),
            Some(p) if !p.active => Some(DEPROVISIONED),
            Some(_) if self.seat_suspended_by_directory => Some(DEPROVISIONED),
            Some(_) => None,
        }
    }
}

/// One directory user, with what a decision needs of it.
pub(super) struct DirectoryPerson {
    pub active: bool,
    /// `scim_users.link_state`.
    pub link_state: String,
    /// The account the directory user holds.
    pub user_id: Option<Uuid>,
    /// That account is managed by this organization.
    pub account_managed_here: bool,
}

/// The account an SSO link names.
pub(super) struct LinkedAccount {
    /// `None` when the account is gone (a link cannot outlive it; this is a race).
    pub user: Option<User>,
    /// The account's seat in this organization.
    pub seat: Option<OrganizationMember>,
    /// The link was made on a NameID an IdP may reassign.
    pub name_id_reassignable: bool,
    /// The asserted address is a verified address of the linked account (an address of a
    /// managed account counts as verified here).
    pub email_on_account: bool,
}

/// What the sign-in does.
pub(super) enum Decision {
    /// Sign the linked account in ([`LinkedAccount::user`]). Its seat in this organization is
    /// [`LinkedAccount::seat`]; with `create_seat` there is none and the sign-in creates one
    /// (auto-provisioning).
    SignIn {
        create_seat: bool,
    },
    /// Create the account, its seat, its link and the sign-in.
    Provision,
    /// A directory (SCIM) created this account for this person: the address the IdP vouches for
    /// is the one the directory created it with, so link it without a proof (CUJ 6a). The commit
    /// marks the address verified, links it (`linked_via = directory`) and signs in.
    LinkWithoutProof {
        user_id: Uuid,
    },
    /// An account the sign-in may be for exists and is not linked: the person must prove they
    /// hold it (§A.11). The sign-in becomes a pending link for `user_id`; rules 5 to 7 run after
    /// the proof ([`decide_after_proof`]).
    NeedsProof {
        user_id: Uuid,
    },
    Refuse(Refusal),
}

/// A refused sign-in: the reason code the audit event records, and the error code and message
/// the callback turns into the public code (`sso::public_sso_code`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Refusal {
    pub reason: &'static str,
    pub code: &'static str,
    pub message: &'static str,
}

impl From<Refusal> for ApiError {
    fn from(r: Refusal) -> Self {
        ApiError::forbidden(r.code, r.message)
    }
}

const DOMAIN_MESSAGE: &str = "This e-mail domain is not allowed for this organization";

const NO_VERIFIED_DOMAINS: Refusal = Refusal {
    reason: "no_verified_domains",
    code: "sso_domain_not_allowed",
    message: DOMAIN_MESSAGE,
};
const DOMAIN_NOT_ALLOWED: Refusal = Refusal {
    reason: "domain_not_allowed",
    code: "sso_domain_not_allowed",
    message: DOMAIN_MESSAGE,
};
const EMAIL_UNVERIFIED: Refusal = Refusal {
    reason: "email_unverified",
    code: "sso_email_unverified",
    message: "The identity provider has not verified this e-mail address",
};
const LINK_UNVERIFIED: Refusal = Refusal {
    reason: "link_unverified",
    code: "sso_link_unverified",
    message: "This address belongs to an account that has not verified it",
};
const LINK_AMBIGUOUS: Refusal = Refusal {
    reason: "link_ambiguous",
    code: "sso_link_ambiguous",
    message: "This address belongs to more than one account",
};
const IDP_MFA_REQUIRED: Refusal = Refusal {
    reason: "idp_mfa_required",
    code: "idp_mfa_required",
    message: "Your organization requires multi-factor authentication at its identity provider",
};
const ACCOUNT_NOT_ACTIVE: Refusal = Refusal {
    reason: "sign_in_refused",
    code: "account_not_active",
    message: "This account cannot sign in",
};
const MEMBERSHIP_SUSPENDED: Refusal = Refusal {
    reason: "sign_in_refused",
    code: "membership_suspended",
    message: "Your membership of this organization is suspended",
};
const NOT_A_MEMBER: Refusal = Refusal {
    reason: "sign_in_refused",
    code: "user_is_not_a_member",
    message: "User is not a member of this organization",
};
/// An authoritative directory does not know this person, or has not made their seat yet.
pub(super) const NOT_PROVISIONED: Refusal = Refusal {
    reason: "not_provisioned",
    code: "sso_not_provisioned",
    message: "Your organization has not set you up to sign in here",
};
/// An authoritative directory deactivated this person.
pub(super) const DEPROVISIONED: Refusal = Refusal {
    reason: "deprovisioned",
    code: "sso_deprovisioned",
    message: "Your organization has removed your access",
};
const NO_ACCOUNT: Refusal = Refusal {
    reason: "sign_in_refused",
    code: "user_not_found_and_auto",
    message: "User not found and auto-provisioning is disabled",
};

/// One sign-in attempt as the callbacks hand it over.
pub(super) struct Attempt {
    pub identity: SsoIdentity,
    pub key: LinkKey,
    /// What the IdP said about the address (SAML: always `true`).
    pub email_verified: bool,
    /// The IdP says the person used more than one factor (§A.6).
    pub idp_mfa: bool,
    /// Who began the sign-in, and for `sp` the hosted page's id of it (§A.1).
    pub initiated: Initiated,
    pub flow_id: Option<String>,
    /// The keyed hash of the IdP's NameID (`ProtectionKey::idp_session_key`), for a SAML sign-in:
    /// recorded with the session so an IdP logout can end it. `None` for OIDC and for a dry run.
    pub idp_session_hash: Option<String>,
}

/// What a sign-in came to: a session and its handoff, or a pending link the person must prove.
pub(super) enum Outcome {
    SignedIn(Box<SignedIn>),
    NeedsProof(PendingLink),
}

/// The two secrets of a pending link (§A.11): the first goes in the confirm page's URL fragment,
/// the second in the `treato_sso_handoff` cookie. Only their hashes are stored.
pub(super) struct PendingLink {
    pub secret: String,
    pub browser_token: String,
}

/// Domain gate and sign-in, for SAML and OIDC alike. A person whose subject at this IdP is
/// linked to an account signs in to it without the domain check (they were admitted before,
/// and the IdP may have changed their address). Anyone else must have an e-mail address on one
/// of the organization's verified domains, and the IdP must not have said the address is
/// unverified (`email_verified`); an organization with no verified domain cannot admit anyone
/// this way. A new address creates an account; an existing account is not signed in by address
/// alone: the sign-in leaves a pending link for the person to prove (see
/// [`Decision::NeedsProof`]).
///
/// On refusal the first value is the reason code for the audit event.
pub(super) async fn sign_in(
    state: &AppState,
    org: &Organization,
    attempt: Attempt,
) -> Result<Outcome, (&'static str, ApiError)> {
    let resolution = resolve(state, org, &attempt)
        .await
        .map_err(|e| ("storage_error", ApiError::from(e)))?;
    match decide(org, &resolution) {
        Decision::Refuse(refusal) => Err((refusal.reason, refusal.into())),
        Decision::NeedsProof { user_id } => {
            create_pending(state, org, &resolution, &attempt, user_id)
                .await
                .map(Outcome::NeedsProof)
                .map_err(|e| ("storage_error", ApiError::from(e)))
        }
        decision => commit(state, org, &resolution, decision, &attempt)
            .await
            .map(|signed_in| Outcome::SignedIn(Box::new(signed_in)))
            .map_err(|e| ("sign_in_refused", e)),
    }
}

/// What a sign-in would have done, for a test of the connection (design Phase B, B2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Verdict {
    WouldSignIn,
    WouldProvision,
    WouldNeedProof,
    /// Refused with this public code (`Refusal::code`).
    Refused(&'static str),
}

impl Verdict {
    /// `would_sign_in`, `would_provision`, `would_need_proof` or `refused:<code>`.
    pub(super) fn label(self) -> String {
        match self {
            Self::WouldSignIn => "would_sign_in".to_string(),
            Self::WouldProvision => "would_provision".to_string(),
            Self::WouldNeedProof => "would_need_proof".to_string(),
            Self::Refused(code) => format!("refused:{code}"),
        }
    }
}

/// What [`sign_in`] would decide for `attempt` against `config`, the connection under test (the
/// draft, whose attestation B6 reads from it): `resolve` and `decide` on a clone of the
/// organization whose `sso_config` is that connection, and nothing else. It never calls
/// [`commit`] or [`create_pending`], so no account, seat, link, session, handoff or pending
/// link is written.
pub(super) async fn dry_run(
    state: &AppState,
    org: &Organization,
    config: &SsoConfig,
    attempt: &Attempt,
) -> treato_common::Result<Verdict> {
    let mut under_test = org.clone();
    under_test.sso_config = Some(config.clone());
    let resolution = resolve(state, &under_test, attempt).await?;
    Ok(match decide(&under_test, &resolution) {
        Decision::Refuse(refusal) => Verdict::Refused(refusal.code),
        Decision::NeedsProof { .. } => Verdict::WouldNeedProof,
        Decision::Provision => Verdict::WouldProvision,
        Decision::SignIn { .. } | Decision::LinkWithoutProof { .. } => Verdict::WouldSignIn,
    })
}

/// The methods a sign-in through the IdP records: `["sso"]`, plus `idp_mfa` when the IdP said
/// the person used more than one factor.
pub(super) fn sso_methods(idp_mfa: bool) -> Vec<String> {
    let mut methods = vec!["sso".to_string()];
    if idp_mfa {
        methods.push("idp_mfa".to_string());
    }
    methods
}

/// Leave a pending link for `user_id`, the account the person must prove they hold (§A.11). It
/// keeps what the sign-in needs once the proof is in (the IdP key and subject, what the IdP
/// proved, who began it, the name and groups) and never the address or the raw attributes.
async fn create_pending(
    state: &AppState,
    org: &Organization,
    r: &Resolution,
    attempt: &Attempt,
    user_id: Uuid,
) -> treato_common::Result<PendingLink> {
    let (secret, browser_token) = (generate_token(), generate_token());
    let now = Utc::now();
    state
        .storage
        .sso_link_pending()
        .insert(&SsoLinkPending {
            id_hash: handoff_hash(&secret),
            browser_hash: handoff_hash(&browser_token),
            organization_id: org.id,
            user_id,
            idp_key: r.key.idp_key.clone(),
            subject: r.key.subject.clone(),
            name_id_format: r.key.name_id_format.map(str::to_string),
            amr: sso_methods(r.idp_mfa),
            initiated: attempt.initiated,
            flow_id: attempt.flow_id.clone(),
            identity: serde_json::json!({
                "name": r.identity.name,
                "groups": r.identity.groups,
                "external_id": r.identity.external_id,
                // The keyed hash of the IdP's NameID, never the NameID: the session this link
                // makes after the proof is recorded under it (single logout). Absent for OIDC
                // and in rows written before phase C.
                "idp_session_hash": attempt.idp_session_hash,
            }),
            otp_request_id: None,
            created_at: now,
            attempts: 0,
            expires_at: now + Duration::seconds(PENDING_TTL_SECS),
        })
        .await?;
    Ok(PendingLink {
        secret,
        browser_token,
    })
}

/// Read what the decision needs.
pub(super) async fn resolve(
    state: &AppState,
    org: &Organization,
    attempt: &Attempt,
) -> treato_common::Result<Resolution> {
    let (identity, key) = (attempt.identity.clone(), attempt.key.clone());
    let orgs = state.storage.organizations();
    let users = state.storage.users();
    let accounts = state
        .storage
        .credentials()
        .find_accounts_by_email(&identity.email)
        .await?;
    let link = state
        .storage
        .sso_links()
        .get(org.id, &key.idp_key, &key.subject)
        .await?;

    let mut linked = None;
    if let Some(link) = link {
        // An account this organization's SSO created has an address nobody verified (the IdP's
        // claim does not verify it, §A.3), so for the NameID rule alone its addresses count as
        // verified: without that, every provisioned account would fail its second sign-in
        // under the default `emailAddress` NameID (§A.4).
        let managed_here = users.managed_by_org(link.user_id).await? == Some(org.id);
        linked = Some(LinkedAccount {
            user: users.get(link.user_id).await?,
            seat: orgs.get_member(org.id, link.user_id).await?,
            name_id_reassignable: link
                .name_id_format
                .as_deref()
                .is_some_and(|format| REASSIGNABLE_NAME_ID_FORMATS.contains(&format)),
            // `accounts` are the accounts that hold the asserted address, so a match by id is
            // an equal address.
            email_on_account: accounts
                .iter()
                .any(|a| a.user_id == link.user_id && (a.verified || managed_here)),
        });
    }

    let (email_domain, verified_domains) = if linked.is_some() {
        (None, Vec::new())
    } else {
        let domain = identity
            .email
            .rsplit('@')
            .next()
            .and_then(|domain| normalize_domain(domain).ok());
        // Only approved domains admit anyone (B3b).
        let verified = orgs.approved_domains(org.id).await?;
        (domain, verified)
    };
    let directory = directory_facts(
        state,
        org,
        &identity.email,
        linked.as_ref().and_then(|l| l.user.as_ref().map(|u| u.id)),
    )
    .await?;
    Ok(Resolution {
        identity,
        key,
        email_verified: attempt.email_verified,
        idp_mfa: attempt.idp_mfa,
        email_domain,
        verified_domains,
        accounts,
        link: linked,
        directory,
    })
}

/// What the organization's directory says about the person, when directory sync is on and the
/// organization has a directory. Looked up by the asserted work address only for a person with no
/// link (a linked person is found by their account). `None` when the flag is off, so nothing SCIM
/// reaches a sign-in then.
async fn directory_facts(
    state: &AppState,
    org: &Organization,
    email: &str,
    linked_user: Option<Uuid>,
) -> treato_common::Result<Option<DirectoryFacts>> {
    if !state.config.security.scim_enabled {
        return Ok(None);
    }
    let scim = state.storage.scim();
    let Some(directory) = scim.directory_for_org(org.id).await? else {
        return Ok(None);
    };
    let found = match linked_user {
        Some(user_id) => scim
            .live_user_for_account(directory.id, user_id)
            .await?
            .into_iter()
            .collect::<Vec<_>>(),
        // Two directory users with one address are ambiguous: neither is used.
        None => {
            scim.live_users_by_email(directory.id, &email.trim().to_lowercase(), 2)
                .await?
        }
    };
    let mut person = None;
    if let [only] = found.as_slice() {
        let account_managed_here = match only.user_id {
            Some(id) => state.storage.users().managed_by_org(id).await? == Some(org.id),
            None => false,
        };
        person = Some(DirectoryPerson {
            active: only.active,
            link_state: only.link_state.clone(),
            user_id: only.user_id,
            account_managed_here,
        });
    }
    let (exempt, seat_suspended_by_directory) = match linked_user {
        Some(user_id) => (
            scim.is_exempt(org.id, user_id).await?,
            scim.seat_suspended_by_directory(org.id, user_id).await?,
        ),
        None => (false, false),
    };
    Ok(Some(DirectoryFacts {
        authoritative: directory.state() == treato_storage::scim::DirectoryState::Authoritative,
        person,
        exempt,
        seat_suspended_by_directory,
    }))
}

/// What the directory says about a person who has just proved an account (the proof path's
/// version of the lookup): found by the address they signed in with, exempt by their account.
pub(super) async fn directory_facts_after_proof(
    state: &AppState,
    org: &Organization,
    email: &str,
    user_id: Uuid,
) -> treato_common::Result<Option<DirectoryFacts>> {
    let Some(mut facts) = directory_facts(state, org, email, None).await? else {
        return Ok(None);
    };
    let scim = state.storage.scim();
    facts.exempt = scim.is_exempt(org.id, user_id).await?;
    facts.seat_suspended_by_directory = scim.seat_suspended_by_directory(org.id, user_id).await?;
    Ok(Some(facts))
}

/// The decision, in the order the design gives (§A.3), keeping each refusal the sign-in always
/// had. Rule 1 (the organization is active and has a connection) is checked by the callers
/// before the IdP is called.
pub(super) fn decide(org: &Organization, r: &Resolution) -> Decision {
    match decide_account(org, r) {
        // Rule 7 (Q3): an organization that requires MFA admits a sign-in only when the IdP
        // says the person used more than one factor, or the connection signed in through (the
        // draft under test in a dry run) carries the owner-approved attestation (B6).
        Decision::SignIn { .. } | Decision::Provision
            if org.is_mfa_required && !r.idp_mfa && !attested(org) =>
        {
            Decision::Refuse(IDP_MFA_REQUIRED)
        }
        decision => decision,
    }
}

/// Rules 2 to 6.
fn decide_account(org: &Organization, r: &Resolution) -> Decision {
    let auto_provision = org.settings.auto_provision_users;
    let Some(link) = &r.link else {
        return decide_unlinked(r, auto_provision);
    };
    let Some(user) = &link.user else {
        return Decision::Refuse(NOT_A_MEMBER);
    };
    // Rule 2: a NameID an IdP may reassign names the linked account only while the address the
    // IdP asserts is still that account's.
    if link.name_id_reassignable && !link.email_on_account {
        return Decision::NeedsProof { user_id: user.id };
    }
    // The directory's rule runs before the account-status rule, so a person it deactivated sees
    // `sso_deprovisioned` even when their account is suspended too.
    if let Some(refusal) = r.directory.as_ref().and_then(DirectoryFacts::refusal) {
        return Decision::Refuse(refusal);
    }
    member_decision(
        user,
        link.seat.as_ref(),
        auto_provision,
        r.directory.as_ref(),
    )
}

/// Rules 5 and 6: the account's status, then its seat in this organization.
fn member_decision(
    user: &User,
    seat: Option<&OrganizationMember>,
    auto_provision: bool,
    directory: Option<&DirectoryFacts>,
) -> Decision {
    if user.status != UserStatus::Active {
        return Decision::Refuse(ACCOUNT_NOT_ACTIVE);
    }
    match seat {
        Some(seat) if seat.status == MemberStatus::Suspended => {
            Decision::Refuse(MEMBERSHIP_SUSPENDED)
        }
        // An authoritative directory makes the seats (the worker); a sign-in never does, whatever
        // `auto_provision_users` says.
        None if directory.is_some_and(DirectoryFacts::governs) => Decision::Refuse(NOT_PROVISIONED),
        None if !auto_provision => Decision::Refuse(NOT_A_MEMBER),
        seat => Decision::SignIn {
            create_seat: seat.is_none(),
        },
    }
}

/// Rules 5 to 7 for a person who has just proved the account (§A.11, §A.3): the status, the
/// seat (created with the default role when auto-provisioning is on), and the organization's MFA
/// rule. `idp_mfa` is what the IdP said at the sign-in the pending link came from.
pub(super) fn decide_after_proof(
    org: &Organization,
    user: &User,
    seat: Option<&OrganizationMember>,
    idp_mfa: bool,
    directory: Option<&DirectoryFacts>,
) -> Decision {
    if let Some(refusal) = directory.and_then(DirectoryFacts::refusal) {
        return Decision::Refuse(refusal);
    }
    match member_decision(user, seat, org.settings.auto_provision_users, directory) {
        Decision::SignIn { .. } if org.is_mfa_required && !idp_mfa && !attested(org) => {
            Decision::Refuse(IDP_MFA_REQUIRED)
        }
        decision => decision,
    }
}

/// The organization's connection attests that its IdP requires more than one factor (B6).
fn attested(org: &Organization) -> bool {
    super::sso_mfa::attests(org.sso_config.as_ref())
}

/// Rules 3 and 4: a subject with no link. The domain gate, then the account the address holds.
fn decide_unlinked(r: &Resolution, auto_provision: bool) -> Decision {
    if r.verified_domains.is_empty() {
        return Decision::Refuse(NO_VERIFIED_DOMAINS);
    }
    let allowed = r
        .email_domain
        .as_ref()
        .is_some_and(|domain| r.verified_domains.contains(domain));
    if !allowed {
        return Decision::Refuse(DOMAIN_NOT_ALLOWED);
    }
    if !r.email_verified {
        return Decision::Refuse(EMAIL_UNVERIFIED);
    }
    // An authoritative directory only admits the people it lists: an address it does not know is
    // not provisioned, a deactivated person is deprovisioned (nothing is created, whatever
    // `auto_provision_users` says).
    if let Some(refusal) = r.directory.as_ref().and_then(DirectoryFacts::refusal) {
        return Decision::Refuse(refusal);
    }
    // A directory created this account for this address (and this organization manages it), and
    // it is the only one that holds the address: both gates above passed, so link it.
    if let Some(person) = r.directory.as_ref().and_then(|d| d.person.as_ref()) {
        if let (true, "created", true, Some(user_id), [only]) = (
            person.active,
            person.link_state.as_str(),
            person.account_managed_here,
            person.user_id,
            r.accounts.as_slice(),
        ) {
            if only.user_id == user_id {
                return Decision::LinkWithoutProof { user_id };
            }
        }
    }
    match r.accounts.as_slice() {
        [] if r.directory.as_ref().is_some_and(|d| d.authoritative) => {
            // The directory lists them but no account exists yet: the worker makes it.
            Decision::Refuse(NOT_PROVISIONED)
        }
        [] if auto_provision => Decision::Provision,
        [] => Decision::Refuse(NO_ACCOUNT),
        [account] if account.verified => Decision::NeedsProof {
            user_id: account.user_id,
        },
        [_] => Decision::Refuse(LINK_UNVERIFIED),
        _ => Decision::Refuse(LINK_AMBIGUOUS),
    }
}

/// Carry out the decision in one transaction: the account, its seat and its link as the
/// decision says, then the session.
pub(super) async fn commit(
    state: &AppState,
    org: &Organization,
    r: &Resolution,
    decision: Decision,
    attempt: &Attempt,
) -> Result<SignedIn, ApiError> {
    let storage = &state.storage;
    let (orgs, users) = (storage.organizations(), storage.users());
    let now = Utc::now();
    let mut tx = storage.begin().await?;
    let (user, new_account) = match decision {
        Decision::Refuse(refusal) => return Err(refusal.into()),
        Decision::NeedsProof { .. } => {
            return Err(ApiError::internal_from(
                "an SSO sign-in that needs a proof was committed",
            ))
        }
        Decision::SignIn { create_seat } => {
            let linked = r.link.as_ref();
            let user = linked
                .and_then(|l| l.user.clone())
                .ok_or_else(|| ApiError::from(NOT_A_MEMBER))?;
            let seat = linked.and_then(|l| l.seat.as_ref());
            write_seat_in(&mut tx, state, org, &user, seat, create_seat, &r.identity).await?;
            (user, false)
        }
        Decision::LinkWithoutProof { user_id } => {
            let user = users
                .get(user_id)
                .await?
                .ok_or_else(|| ApiError::from(NOT_A_MEMBER))?;
            // The IdP vouched for the address and the directory created the account with it, so
            // the address is now verified. If another account holds it verified by now, nothing
            // is linked: the directory user becomes a conflict.
            match storage
                .user_admin()
                .set_contact_verified_in(
                    &mut tx,
                    user_id,
                    treato_storage::user_admin::Contact::Email,
                    true,
                )
                .await
            {
                Ok(_) => {}
                Err(treato_common::Error::UserAlreadyExists) => {
                    drop(tx);
                    if let Err(e) = storage
                        .scim()
                        .mark_conflict_for_account(org.id, user_id)
                        .await
                    {
                        tracing::error!(error = %e, "Marking a directory conflict failed");
                    }
                    return Err(LINK_AMBIGUOUS.into());
                }
                Err(e) => return Err(e.into()),
            }
            let held = storage
                .sso_links()
                .link_after_proof_in(
                    &mut tx,
                    &SsoLink {
                        organization_id: org.id,
                        idp_key: r.key.idp_key.clone(),
                        subject: r.key.subject.clone(),
                        name_id_format: r.key.name_id_format.map(str::to_string),
                        user_id,
                        linked_at: now,
                        linked_via: LinkedVia::Directory,
                    },
                )
                .await?;
            if !held {
                // The subject belongs to another account: start over.
                return Err(LINK_AMBIGUOUS.into());
            }
            for (directory_id, scim_user_id) in storage
                .scim()
                .mark_linked_in(&mut tx, org.id, user_id)
                .await?
            {
                storage
                    .scim()
                    .enqueue_in(&mut tx, directory_id, scim_user_id)
                    .await?;
            }
            // Rules 5 to 7 run as after any proof: status, seat, the organization's MFA rule.
            let seat = orgs.get_member(org.id, user_id).await?;
            match decide_after_proof(org, &user, seat.as_ref(), r.idp_mfa, r.directory.as_ref()) {
                Decision::SignIn { create_seat } => {
                    write_seat_in(
                        &mut tx,
                        state,
                        org,
                        &user,
                        seat.as_ref(),
                        create_seat,
                        &r.identity,
                    )
                    .await?;
                }
                Decision::Refuse(refusal) => return Err(refusal.into()),
                _ => return Err(ApiError::internal()),
            }
            (user, false)
        }
        Decision::Provision => {
            let user = new_account(&r.identity);
            users.create_in(&mut tx, &user).await?;
            users
                .set_managed_by_org_in(&mut tx, user.id, org.id)
                .await?;
            storage
                .credentials()
                .create_in(&mut tx, &new_email_credential(&user))
                .await?;
            orgs.add_member_in(&mut tx, &new_seat(org, user.id, &r.identity))
                .await?;
            storage
                .sso_links()
                .insert_in(
                    &mut tx,
                    &SsoLink {
                        organization_id: org.id,
                        idp_key: r.key.idp_key.clone(),
                        subject: r.key.subject.clone(),
                        name_id_format: r.key.name_id_format.map(str::to_string),
                        user_id: user.id,
                        linked_at: now,
                        linked_via: LinkedVia::Provisioned,
                    },
                )
                .await?;
            (user, true)
        }
    };
    let (secret, browser_token) = start_session_in(
        &mut tx,
        state,
        org,
        &user,
        r.idp_mfa,
        attempt.initiated,
        attempt.flow_id.clone(),
    )
    .await?;
    if let Some(hash) = &attempt.idp_session_hash {
        record_idp_session_in(&mut tx, state, org.id, user.id, hash).await?;
    }
    tx.commit().await.map_err(|e| {
        treato_common::Error::Storage(format!("Failed to commit the SSO sign-in: {e}"))
    })?;
    Ok(SignedIn {
        user,
        new_account,
        handoff_secret: secret,
        browser_token,
    })
}

/// How long an IdP-session row outlives its sign-in: the longest lifetime a session of that
/// sign-in can have (the native 90 days: the app sessions made from the handoff, `session.rs`),
/// and a day more. Written from the lifetime constants, so a change to them flows through.
fn idp_session_lifetime() -> Duration {
    treato_common::SessionLifetime::web()
        .absolute
        .max(treato_common::SessionLifetime::native().absolute)
        + Duration::days(1)
}

/// Record, on the sign-in's transaction, that `user_id` signed in to `org_id` as the IdP identity
/// `name_id_hash` (single logout, phase C). A repeated sign-in keeps one row and the later expiry.
pub(super) async fn record_idp_session_in(
    conn: &mut treato_storage::PgConnection,
    state: &AppState,
    org_id: Uuid,
    user_id: Uuid,
    name_id_hash: &str,
) -> Result<(), ApiError> {
    state
        .storage
        .sso_idp_sessions()
        .upsert_in(
            conn,
            org_id,
            user_id,
            name_id_hash,
            Utc::now() + idp_session_lifetime(),
        )
        .await?;
    Ok(())
}

/// The seat a sign-in of an existing account works with: record the sign-in on the seat it
/// has, or create one with the default role (`create_seat`).
pub(super) async fn write_seat_in(
    conn: &mut treato_storage::PgConnection,
    state: &AppState,
    org: &Organization,
    user: &User,
    seat: Option<&OrganizationMember>,
    create_seat: bool,
    identity: &SsoIdentity,
) -> Result<(), ApiError> {
    let orgs = state.storage.organizations();
    match seat.filter(|_| !create_seat) {
        Some(seat) => {
            let mut seat = seat.clone();
            seat.sso_identity = Some(identity.clone());
            seat.last_sso_login = Some(Utc::now());
            orgs.update_member_in(conn, &seat).await?;
        }
        None => {
            orgs.add_member_in(conn, &new_seat(org, user.id, identity))
                .await?
        }
    }
    Ok(())
}

/// The session acts only in this organization and only with what the IdP proved (§A.5, §A.7);
/// the browser gets to it through the handoff (§A.1). Both secrets are made here and only their
/// hashes are stored, on the caller's transaction. Returns `(handoff secret, browser token)`.
pub(super) async fn start_session_in(
    conn: &mut treato_storage::PgConnection,
    state: &AppState,
    org: &Organization,
    user: &User,
    idp_mfa: bool,
    initiated: Initiated,
    flow_id: Option<String>,
) -> Result<(String, String), ApiError> {
    let storage = &state.storage;
    let session = new_session(state, org, user, idp_mfa);
    storage.sessions().create_in(conn, &session).await?;
    let (secret, browser_token) = (generate_token(), generate_token());
    storage
        .sso_handoffs()
        .insert_in(
            conn,
            &SsoHandoff {
                handoff_hash: handoff_hash(&secret),
                browser_hash: handoff_hash(&browser_token),
                session_id: session.id,
                initiated,
                flow_id,
                expires_at: Utc::now() + Duration::seconds(HANDOFF_TTL_SECS),
            },
        )
        .await?;
    Ok((secret, browser_token))
}

/// How long a handoff can be taken (§A.1).
pub(super) const HANDOFF_TTL_SECS: i64 = 60;

/// SHA-256 of a handoff secret or browser token, hex: what `sso_handoffs` stores.
pub(super) fn handoff_hash(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

/// The seat a sign-in creates: the organization's default role, never more.
fn new_seat(org: &Organization, user_id: Uuid, identity: &SsoIdentity) -> OrganizationMember {
    let now = Utc::now();
    OrganizationMember {
        id: Uuid::new_v4(),
        organization_id: org.id,
        user_id,
        role: org.settings.default_role,
        sso_identity: Some(identity.clone()),
        joined_at: now,
        last_sso_login: Some(now),
        status: MemberStatus::Active,
        invited_by: None,
        roles: Vec::new(),
        custom_roles: Vec::new(),
    }
}

/// A new account for an identity: no password (SSO accounts sign in through the IdP), and the
/// address unverified. NC3 FIX: the IdP's e-mail claim is not trusted to verify it. The account is
/// built by `managed_account`, which a directory create shares.
fn new_account(identity: &SsoIdentity) -> User {
    super::managed_account::new_user(&identity.email, identity.name.clone())
}

/// The unverified e-mail credential of an account the sign-in creates (see [`new_account`]).
fn new_email_credential(user: &User) -> Credential {
    super::managed_account::new_email_credential(user)
}

/// The session of a user who has just proved their identity through the IdP (§A.7): web
/// lifetime, no client (the hosted session), bound to the organization, `amr` `["sso"]` or
/// `["sso","idp_mfa"]`, no `acr`. Neither method is a factor class, so the session is never
/// multi-factor on the IdP's say-so (§A.6). The refresh token is random and nobody has it: the
/// handoff gives the browser a new one (`use = "web_session"`) or none (`"authorize"`). The
/// sign-in itself is recorded by `sso::record_sso_sign_in`.
fn new_session(state: &AppState, org: &Organization, user: &User, idp_mfa: bool) -> Session {
    let now = Utc::now();
    let refresh_token = treato_auth_core::JwtService::create_refresh_token(&state.jwt_service);
    let hash = treato_auth_core::JwtService::hash_refresh_token(&refresh_token);
    let methods = sso_methods(idp_mfa);
    let mut session = Session::new(user.id, hash, now + SessionLifetime::web().idle)
        .with_family(Uuid::new_v4())
        .with_assurance(SessionAssurance::verified(Some(&methods), now));
    session.sso_org_id = Some(org.id);
    session
}

#[cfg(test)]
mod tests {
    //! `decide` is pure: no database, no state.

    use super::*;
    use treato_common::{MemberRole, SsoProviderType};

    const DOMAIN: &str = "hospital.example";

    fn org(auto_provision: bool) -> Organization {
        let mut org = Organization::new("Hospital".into(), "hospital".into(), Uuid::new_v4());
        org.settings.auto_provision_users = auto_provision;
        org
    }

    fn account(user_id: Uuid, verified: bool) -> AccountMatch {
        AccountMatch {
            user_id,
            status: UserStatus::Active,
            verified,
            via_credential: true,
            via_legacy_email: false,
        }
    }

    /// A sign-in of a linked, active account with a seat, whose NameID is not reassignable.
    fn linked(org: &Organization) -> Resolution {
        let user = User::new(format!("asha@{DOMAIN}"), String::new());
        let seat = OrganizationMember::new(org.id, user.id, MemberRole::Member);
        Resolution {
            identity: SsoIdentity {
                provider_type: SsoProviderType::Oidc,
                external_id: "https://idp.example sub-1".into(),
                email: format!("asha@{DOMAIN}"),
                name: None,
                groups: Vec::new(),
                raw_attributes: serde_json::json!({}),
            },
            key: LinkKey {
                idp_key: "oidc|https://idp.example|client".into(),
                subject: "sub-1".into(),
                name_id_format: None,
            },
            email_verified: true,
            idp_mfa: false,
            email_domain: None,
            verified_domains: Vec::new(),
            accounts: vec![account(user.id, true)],
            link: Some(LinkedAccount {
                user: Some(user),
                seat: Some(seat),
                name_id_reassignable: false,
                email_on_account: true,
            }),
            directory: None,
        }
    }

    /// A first sign-in on a verified domain: no link, no account holds the address.
    fn unlinked() -> Resolution {
        let mut r = linked(&org(true));
        r.link = None;
        r.accounts.clear();
        r.email_domain = Some(DOMAIN.into());
        r.verified_domains = vec![DOMAIN.into()];
        r
    }

    fn user_of(r: &mut Resolution) -> &mut User {
        r.link.as_mut().unwrap().user.as_mut().unwrap()
    }

    fn seat_of(r: &mut Resolution) -> &mut Option<OrganizationMember> {
        &mut r.link.as_mut().unwrap().seat
    }

    fn refused(decision: Decision) -> Refusal {
        match decision {
            Decision::Refuse(refusal) => refusal,
            Decision::SignIn { .. } => panic!("signed in"),
            Decision::Provision => panic!("provisioned"),
            Decision::NeedsProof { .. } => panic!("needs proof"),
            Decision::LinkWithoutProof { .. } => panic!("linked without a proof"),
        }
    }

    fn person(state: &str, managed: bool, user_id: Uuid) -> DirectoryFacts {
        DirectoryFacts {
            authoritative: false,
            person: Some(DirectoryPerson {
                active: true,
                link_state: state.to_string(),
                user_id: Some(user_id),
                account_managed_here: managed,
            }),
            exempt: false,
            seat_suspended_by_directory: false,
        }
    }

    /// A first sign-in whose address the directory created a managed account for.
    fn created_here() -> (Resolution, Uuid) {
        let mut r = unlinked();
        let id = Uuid::new_v4();
        r.accounts = vec![account(id, false)];
        r.directory = Some(person("created", true, id));
        (r, id)
    }

    #[test]
    fn a_directory_created_account_links_without_a_proof_when_the_idp_verifies_the_address() {
        let (r, id) = created_here();
        match decide(&org(true), &r) {
            Decision::LinkWithoutProof { user_id } => assert_eq!(user_id, id),
            _ => panic!("expected LinkWithoutProof"),
        }
        // Whatever the organization's auto-provision says.
        assert!(matches!(
            decide(&org(false), &r),
            Decision::LinkWithoutProof { .. }
        ));
    }

    #[test]
    fn an_idp_that_does_not_verify_the_address_is_refused_even_for_a_directory_account() {
        let (mut r, _) = created_here();
        r.email_verified = false;
        assert_eq!(refused(decide(&org(true), &r)).code, "sso_email_unverified");
    }

    #[test]
    fn the_domain_gate_still_applies_to_a_directory_account() {
        let (mut r, _) = created_here();
        r.verified_domains = vec!["other.example.test".into()];
        assert_eq!(
            refused(decide(&org(true), &r)).code,
            "sso_domain_not_allowed"
        );
    }

    #[test]
    fn a_pending_link_user_an_unmanaged_account_or_a_shared_address_still_need_a_proof_or_are_refused(
    ) {
        // A verified account that is not managed here: the usual proof.
        let mut r = unlinked();
        let id = Uuid::new_v4();
        r.accounts = vec![account(id, true)];
        r.directory = Some(person("pending_link", false, id));
        assert!(
            matches!(decide(&org(true), &r), Decision::NeedsProof { user_id } if user_id == id)
        );
        // A `created` row pointing at an account this organization does not manage never links.
        r.directory = Some(person("created", false, id));
        assert!(matches!(
            decide(&org(true), &r),
            Decision::NeedsProof { .. }
        ));
        // An unverified, unmanaged account: refused as always.
        r.accounts = vec![account(id, false)];
        assert_eq!(refused(decide(&org(true), &r)).code, "sso_link_unverified");
        // A managed account that shares the address with another account: ambiguous.
        let (mut r, id) = created_here();
        r.accounts.push(account(Uuid::new_v4(), true));
        assert_eq!(refused(decide(&org(true), &r)).code, "sso_link_ambiguous");
        // The directory user holds an account that is not the one that holds the address.
        let (mut r, _) = created_here();
        r.directory = Some(person("created", true, id));
        assert_eq!(refused(decide(&org(true), &r)).code, "sso_link_unverified");
        // An inactive directory user does not link.
        let (mut r, id) = created_here();
        r.directory = Some(DirectoryFacts {
            authoritative: false,
            person: Some(DirectoryPerson {
                active: false,
                link_state: "created".into(),
                user_id: Some(id),
                account_managed_here: true,
            }),
            exempt: false,
            seat_suspended_by_directory: false,
        });
        assert_eq!(refused(decide(&org(true), &r)).code, "sso_link_unverified");
    }

    /// Directory facts for a linked sign-in.
    fn facts(authoritative: bool, active: Option<bool>) -> DirectoryFacts {
        DirectoryFacts {
            authoritative,
            person: active.map(|active| DirectoryPerson {
                active,
                link_state: "linked".into(),
                user_id: None,
                account_managed_here: true,
            }),
            exempt: false,
            seat_suspended_by_directory: false,
        }
    }

    fn code(decision: Decision) -> &'static str {
        match decision {
            Decision::Refuse(r) => r.code,
            Decision::SignIn { .. } => "signed_in",
            Decision::Provision => "provision",
            Decision::NeedsProof { .. } => "needs_proof",
            Decision::LinkWithoutProof { .. } => "link_without_proof",
        }
    }

    #[test]
    fn an_authoritative_directory_refuses_the_people_it_does_not_list_or_deactivated() {
        let org = org(true);
        // A linked, non-exempt account with a seat.
        let mut unknown = linked(&org);
        unknown.directory = Some(facts(true, None));
        assert_eq!(code(decide(&org, &unknown)), "sso_not_provisioned");
        let mut off = linked(&org);
        off.directory = Some(facts(true, Some(false)));
        assert_eq!(code(decide(&org, &off)), "sso_deprovisioned");
        let mut listed = linked(&org);
        listed.directory = Some(facts(true, Some(true)));
        assert_eq!(code(decide(&org, &listed)), "signed_in");
        // The directory rule comes before the account-status rule: a deactivated person whose
        // account is suspended too sees `sso_deprovisioned`.
        let mut both = linked(&org);
        both.directory = Some(facts(true, Some(false)));
        user_of(&mut both).status = UserStatus::Suspended;
        assert_eq!(code(decide(&org, &both)), "sso_deprovisioned");
        // A seat the directory suspended is deprovisioned; an administrator's stays as it was.
        let mut dir_suspended = linked(&org);
        let mut f = facts(true, Some(true));
        f.seat_suspended_by_directory = true;
        dir_suspended.directory = Some(f);
        seat_of(&mut dir_suspended).as_mut().unwrap().status = MemberStatus::Suspended;
        assert_eq!(code(decide(&org, &dir_suspended)), "sso_deprovisioned");
        let mut admin_suspended = linked(&org);
        admin_suspended.directory = Some(facts(true, Some(true)));
        seat_of(&mut admin_suspended).as_mut().unwrap().status = MemberStatus::Suspended;
        assert_eq!(code(decide(&org, &admin_suspended)), "membership_suspended");
    }

    #[test]
    fn the_authoritative_refusals_are_public_codes_a_browser_may_see() {
        use super::super::sso::public_sso_code;
        for r in [NOT_PROVISIONED, DEPROVISIONED] {
            assert_eq!(public_sso_code(r.code), r.code);
        }
        assert_eq!(
            public_sso_code(MEMBERSHIP_SUSPENDED.code),
            "sso_membership_suspended"
        );
    }

    #[test]
    fn an_exempt_person_signs_in_as_before() {
        let org = org(false);
        let mut r = linked(&org);
        let mut f = facts(true, None);
        f.exempt = true;
        r.directory = Some(f);
        assert_eq!(code(decide(&org, &r)), "signed_in");
    }

    #[test]
    fn no_seat_is_made_by_a_sign_in_under_an_authoritative_directory_even_with_auto_provision_on() {
        let org = org(true);
        let mut r = linked(&org);
        *seat_of(&mut r) = None;
        assert_eq!(
            code(decide(&org, &r)),
            "signed_in",
            "without a directory auto-provision makes the seat"
        );
        r.directory = Some(facts(true, Some(true)));
        assert_eq!(code(decide(&org, &r)), "sso_not_provisioned");
        // An exempt owner with no seat row keeps the old behaviour.
        let mut f = facts(true, Some(true));
        f.exempt = true;
        r.directory = Some(f);
        assert_eq!(code(decide(&org, &r)), "signed_in");
    }

    #[test]
    fn an_unlinked_address_the_directory_does_not_know_creates_nothing_under_auto_provision() {
        let org = org(true);
        let mut r = unlinked();
        assert_eq!(code(decide(&org, &r)), "provision", "without a directory");
        r.directory = Some(facts(true, None));
        assert_eq!(code(decide(&org, &r)), "sso_not_provisioned");
        r.directory = Some(facts(true, Some(false)));
        assert_eq!(code(decide(&org, &r)), "sso_deprovisioned");
        // Listed, with no account yet: the worker makes it, so the sign-in does not.
        r.directory = Some(facts(true, Some(true)));
        assert_eq!(code(decide(&org, &r)), "sso_not_provisioned");
        // Listed, and an account holds the address verified: the usual proof.
        r.accounts = vec![account(Uuid::new_v4(), true)];
        assert_eq!(code(decide(&org, &r)), "needs_proof");
    }

    #[test]
    fn a_pending_link_proved_later_makes_no_seat_under_an_authoritative_directory() {
        let org = org(true);
        let user = User::new("asha@hospital.example.test".into(), String::new());
        assert!(matches!(
            decide_after_proof(&org, &user, None, false, None),
            Decision::SignIn { create_seat: true }
        ));
        let f = facts(true, Some(true));
        assert_eq!(
            code(decide_after_proof(&org, &user, None, false, Some(&f))),
            "sso_not_provisioned"
        );
        let off = facts(true, Some(false));
        assert_eq!(
            code(decide_after_proof(&org, &user, None, false, Some(&off))),
            "sso_deprovisioned"
        );
    }

    #[test]
    fn observing_and_paused_change_no_decision_over_the_refusals() {
        // The same table with and without a non-authoritative directory.
        let org = org(true);
        let cases: Vec<Resolution> = {
            let mut a = linked(&org);
            user_of(&mut a).status = UserStatus::Suspended;
            let mut b = linked(&org);
            *seat_of(&mut b) = None;
            let mut c = linked(&org);
            seat_of(&mut c).as_mut().unwrap().status = MemberStatus::Suspended;
            vec![a, b, c, unlinked()]
        };
        for (n, mut r) in cases.into_iter().enumerate() {
            let before = code(decide(&org, &r));
            for person in [None, Some(false), Some(true)] {
                r.directory = Some(facts(false, person));
                assert_eq!(
                    code(decide(&org, &r)),
                    before,
                    "case {n}, person {person:?}"
                );
            }
        }
    }

    #[test]
    fn a_linked_account_with_a_seat_signs_in() {
        let org = org(false);
        assert!(matches!(
            decide(&org, &linked(&org)),
            Decision::SignIn { create_seat: false }
        ));
    }

    #[test]
    fn an_inactive_account_is_refused() {
        let org = org(true);
        for status in [UserStatus::Suspended, UserStatus::Deleted] {
            let mut r = linked(&org);
            user_of(&mut r).status = status;
            assert_eq!(refused(decide(&org, &r)).code, "account_not_active");
        }
    }

    #[test]
    fn a_suspended_seat_is_refused_whatever_auto_provision_says() {
        for auto in [false, true] {
            let org = org(auto);
            let mut r = linked(&org);
            seat_of(&mut r).as_mut().unwrap().status = MemberStatus::Suspended;
            assert_eq!(
                refused(decide(&org, &r)).code,
                "membership_suspended",
                "auto_provision {auto}"
            );
        }
    }

    #[test]
    fn no_seat_is_refused_with_auto_provision_off_and_created_with_it_on() {
        let mut r = linked(&org(false));
        *seat_of(&mut r) = None;
        assert_eq!(
            refused(decide(&org(false), &r)).code,
            "user_is_not_a_member"
        );
        assert!(matches!(
            decide(&org(true), &r),
            Decision::SignIn { create_seat: true }
        ));
    }

    #[test]
    fn a_link_to_an_account_that_is_gone_is_refused() {
        let org = org(true);
        let mut r = linked(&org);
        r.link.as_mut().unwrap().user = None;
        assert_eq!(refused(decide(&org, &r)).code, "user_is_not_a_member");
    }

    #[test]
    fn a_link_skips_the_domain_gate() {
        let org = org(true);
        let mut r = linked(&org);
        r.email_verified = false;
        r.email_domain = Some("elsewhere.example".into());
        assert!(matches!(decide(&org, &r), Decision::SignIn { .. }));
    }

    #[test]
    fn a_reassignable_name_id_needs_the_address_to_still_be_the_accounts() {
        let org = org(true);
        let mut r = linked(&org);
        r.link.as_mut().unwrap().name_id_reassignable = true;
        assert!(matches!(decide(&org, &r), Decision::SignIn { .. }));
        r.link.as_mut().unwrap().email_on_account = false;
        assert!(matches!(decide(&org, &r), Decision::NeedsProof { .. }));
        // Whoever the NameID names, an inactive account stays out once it is proven: the proof
        // comes first, then the account's state.
        user_of(&mut r).status = UserStatus::Suspended;
        assert!(matches!(decide(&org, &r), Decision::NeedsProof { .. }));
    }

    #[test]
    fn an_unknown_address_is_provisioned_or_refused_by_auto_provision() {
        let r = unlinked();
        assert!(matches!(decide(&org(true), &r), Decision::Provision));
        assert_eq!(
            refused(decide(&org(false), &r)).code,
            "user_not_found_and_auto"
        );
    }

    #[test]
    fn an_address_that_an_account_holds_needs_a_proof_not_a_sign_in() {
        let org = org(true);
        let mut r = unlinked();
        r.accounts = vec![account(Uuid::new_v4(), true)];
        assert!(matches!(decide(&org, &r), Decision::NeedsProof { .. }));
        r.accounts = vec![account(Uuid::new_v4(), false)];
        assert_eq!(refused(decide(&org, &r)).code, "sso_link_unverified");
        r.accounts = vec![account(Uuid::new_v4(), true), account(Uuid::new_v4(), true)];
        assert_eq!(refused(decide(&org, &r)).code, "sso_link_ambiguous");
    }

    #[test]
    fn the_domain_gate_keeps_its_reasons() {
        let org = org(true);

        let mut r = unlinked();
        r.verified_domains.clear();
        let refusal = refused(decide(&org, &r));
        assert_eq!(
            (refusal.reason, refusal.code),
            ("no_verified_domains", "sso_domain_not_allowed")
        );

        let mut r = unlinked();
        r.email_domain = Some("other.example".into());
        let refusal = refused(decide(&org, &r));
        assert_eq!(
            (refusal.reason, refusal.code),
            ("domain_not_allowed", "sso_domain_not_allowed")
        );
        r.email_domain = None;
        assert_eq!(refused(decide(&org, &r)).reason, "domain_not_allowed");

        let mut r = unlinked();
        r.email_verified = false;
        let refusal = refused(decide(&org, &r));
        assert_eq!(
            (refusal.reason, refusal.code),
            ("email_unverified", "sso_email_unverified")
        );
    }

    #[test]
    fn an_attesting_connection_satisfies_the_requirement_with_no_idp_signal() {
        let mut org = org(true);
        org.is_mfa_required = true;
        let mut config = treato_common::OidcConfig {
            issuer: "https://idp.example".into(),
            client_id: "c".into(),
            client_secret: "s".into(),
            authorization_endpoint: None,
            token_endpoint: None,
            userinfo_endpoint: None,
            jwks_uri: None,
            scopes: vec!["openid".into()],
            claim_mapping: treato_common::OidcClaimMapping::default(),
            idp_enforces_mfa: false,
        };
        org.sso_config = Some(SsoConfig::Oidc(config.clone()));
        assert_eq!(
            refused(decide(&org, &linked(&org))).code,
            "idp_mfa_required"
        );
        config.idp_enforces_mfa = true;
        org.sso_config = Some(SsoConfig::Oidc(config));
        for r in [linked(&org), unlinked()] {
            assert!(!r.idp_mfa);
            assert!(matches!(
                decide(&org, &r),
                Decision::SignIn { .. } | Decision::Provision
            ));
        }
        let resolution = linked(&org);
        let link = resolution.link.as_ref().unwrap();
        assert!(matches!(
            decide_after_proof(
                &org,
                link.user.as_ref().unwrap(),
                link.seat.as_ref(),
                false,
                None
            ),
            Decision::SignIn { .. }
        ));
        // The session it makes still records only what the IdP said.
        assert_eq!(sso_methods(false), vec!["sso".to_string()]);
    }

    #[test]
    fn an_organization_that_requires_mfa_needs_the_idp_to_say_so() {
        let mut org = org(true);
        org.is_mfa_required = true;
        // A linked sign-in and a first one (which would provision) are both held to it.
        for mut r in [linked(&org), unlinked()] {
            assert_eq!(refused(decide(&org, &r)).code, "idp_mfa_required");
            assert_eq!(refused(decide(&org, &r)).reason, "idp_mfa_required");
            r.idp_mfa = true;
            assert!(matches!(
                decide(&org, &r),
                Decision::SignIn { .. } | Decision::Provision
            ));
        }
        // An organization that does not require it is not asked.
        let plain = self::org(true);
        assert!(matches!(
            decide(&plain, &linked(&plain)),
            Decision::SignIn { .. }
        ));
        // The earlier rules keep their own refusals.
        let mut r = linked(&org);
        user_of(&mut r).status = UserStatus::Suspended;
        assert_eq!(refused(decide(&org, &r)).code, "account_not_active");
    }

    #[test]
    fn a_key_part_with_a_pipe_has_no_key() {
        assert_eq!(
            LinkKey::idp_key("saml", "https://idp.example/meta", "nameid").as_deref(),
            Some("saml|https://idp.example/meta|nameid")
        );
        assert_eq!(LinkKey::idp_key("saml", "a|b", "nameid"), None);
        assert_eq!(LinkKey::idp_key("oidc", "https://idp.example", "c|d"), None);
    }
}
