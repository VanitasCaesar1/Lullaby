# Enterprise sign-in for hospitals: SSO fixes and home-realm discovery, org policies, SCIM, setup links, signed AuthnRequests (Wave 3)

*   **Author:** Claude Code (EGM design template), for the Treato founders
*   **Status:** Draft, revision 7. Five review rounds said "not ready"; Round 6 said "ready with
    listed fixes"
    (`/Volumes/Seagate/Code/treato/.egm/enterprise-sso-scim/reviews.md`). Revision 4 applied the
    founder-delegated decisions on Round 3; revision 5 fixed every Round 4 Blocker and design Major
    and added §A.5, "Binding enforcement for SSO-bound sessions"; revision 6 made §A.5 deny by
    default; revision 7 applies the Round 6 fixes (Round 6: "ready with listed fixes"; A0 to A6 may
    start, A7 waits for these fixes). Phase A is specified to commit
    level, with a readiness checklist per commit. Phases B, E, D and
    C are resolved at design level; each gets a short readiness addendum, reviewed before it starts
    ("Phase readiness" notes). Not approved.
*   **Date:** 2026-10-29
*   **Scope:** `docs/PARITY_PLAN.md` Wave 3, items 1 to 5. The audit-log stream of item 2 stays
    open and moves to Wave 4 item 4.
*   **Evidence level:** source read on local `main` at `8a4ad81` (29 Oct 2026), the vendored
    `samael 0.0.22` source, crates.io and docs.rs pages, and Microsoft Entra, Okta and WorkOS
    documentation read on 29 Oct 2026. Line references are to `8a4ad81` and `433ed74`; another agent
    is editing this checkout and lines move, so each commit re-greps them (readiness rule, §A). Nothing was run. Source is not deployment proof.
*   **Entry criteria:**
    *   Wave 2 repair findings 1, 3 and 4 (`docs/PARITY_PLAN.md`). Local `main` shows them as
        `e6d1a75` (console MFA reads the session's methods), `ce66ac3` (step-up on account-takeover
        writes) and `1cd372d` (no owner by add; ownership is `owner_id`). Commit `8a4ad81` also
        changed `amr`: multi-factor means two factor classes (`crates/common/src/amr.rs`).
    *   **Step-up to enrol a new passkey or TOTP when the account already has a factor.** Being
        built now as a Wave 2 repair live fix. This design relies on it and does not specify it.
    *   **For everyone: no owner by invitation, and admins cannot remove or demote co-owners.**
        Being fixed separately by the server agent; an entry criterion of commit A7 (§A.5 people
        limits add the bound-session rules on top).

--------------------------------------------------------------------------------

## Terms

*   **Org:** a treato-auth organization; its id is backendgo's `clinics.id` (program design §7.2).
*   **Governing org:** the active org that has verified an account's email domain
    (`org_sign_in::governing_org`). Founder, 28 Oct 2026: its sign-in policy covers every account on
    that domain, phone code included. Founder, 29 Oct 2026: passkeys included, except owner
    break-glass (§A.12).
*   **Owner:** a person with an Owner seat (`organization_members.role = owner`). `owner_id` names
    the primary owner. Orgs that backendgo created may have a nil `owner_id`, and `put_seat` can
    grant Owner seats, so this design never assumes the primary owner holds a seat.
*   **Privileged account:** one that is the `owner_id` of any org, holds an Owner or Admin seat in
    any org (any status), has any `user_global_roles` row, or has a console role (`users.role` admin
    or super_admin).
*   **Break-glass credential (for an org):** an anchored passkey, or a password followed by an
    anchored TOTP (§A.12).
*   **Stranded owner:** an owner (`owner_id` or Owner seat) with no break-glass credential for the
    org. Links do not count.
*   **Connection:** an org's live SAML or OIDC configuration (`organizations.sso_config`).
*   **Draft:** a connection being edited and tested (phase B).
*   **IdP key:** the string that names the IdP a connection trusts and how it names people (A.5).
*   **SSO link:** an `sso_links` row: subject S at IdP key K is account A in org O. A link implies no
    seat.
*   **Hosted page:** the Treato ID sign-in web app (`web/src/pages/UniversalLogin.tsx`).
*   **Hosted session:** the session a sign-in creates for the hosted page, with `client_id` none.
*   **App session:** the session `/token` creates when an app redeems a code.
*   **SSO-bound session:** a session with `sso_org_id` set. It acts only in that org (§A.5).
*   **Enterprise start:** `organizations.enterprise_started_at`, the time the org first saved an SSO
    configuration, draft or setup link. Anchoring is measured against it.
*   **Anchored factor (for an org):** a passkey or TOTP that the org's IdP or the hospital's mailbox
    could not have created (§A.9). A phone **anchors** under the stricter rule of §A.9 rule 4.
*   **Directory, directory user, managed account:** as in phase E. A managed account is one this
    org's SCIM or SSO created, on its verified domain.
*   **Step-up:** a one-use proof for one purpose (`console_guard.rs`, `X-Treato-Step-Up`).

--------------------------------------------------------------------------------

## Overview

Hospitals expect three things. Staff sign in with the hospital's IdP. The hospital's IT team sets
that up without calling us. When someone leaves, their access goes the same day. Treato ID has
SAML on `samael`, OIDC on `openidconnect`, domain verification and the org sign-in policy. The SSO
round trip has defects that stop public clients from finishing, and nothing keeps a hostile or
careless IdP from taking accounts it should not have.

Build order:

*   **A. SSO fixes and home-realm discovery** (commit-level here). SSO ends in a one-time handoff and
    resumes `POST /oauth/authorize`. `amr`, `acr` and `auth_time` reach tokens. SSO sessions are
    bound to their org. Links are bound to an IdP key. The first link into an existing account needs
    an anchored passkey or TOTP, or, for non-privileged accounts without either, an email code.
    Health refuses SSO. `/identify` routes verified domains to SSO. Passkeys obey enforce SSO, with
    an owner break-glass.
*   **B. Org policies:** drafts, tests, owner approval of every connection and domain change, enforce
    SSO and MFA, the session cap, certificate-expiry emails.
*   **E. SCIM 2.0** with an observing mode, an owner-made switch to authoritative, owner exemptions,
    and a background role recompute.
*   **D. Setup links** for a hospital's IT contact.
*   **C. Signed AuthnRequests** with one sealed SP key per org.

Deferred, with reasons in the appendix: SAML single logout, encrypted assertions, SP key rotation,
a Treato second factor after SSO, department mappings, SCIM token expiry and ETags, the audit-log
stream, Google Workspace directory sync.

## The Problem

From source at `8a4ad81`:

*   **SSO mints codes outside `/authorize`.** `complete_sso_login` (`sso.rs` 1678-1770) sets
    `code_challenge: None` (1737), no `nonce`, fixed scopes, no `state`, and defaults to the literal
    `https://auth.treatoapp.com/account` (1722) for client `treato-sso`, which no source creates.
    `/token` refuses a public client whose code has no challenge (`token.rs` 345-351). It also skips
    what `authorize_with_token` applies: client, redirect and scope checks, consent, `first_party`
    and the Health step-up (`authorize.rs` 305-470).
*   **The SSO-side session is not the one clients hold.** `start_sso_session` (`sso.rs` 1619-1631)
    makes a 30-day session (1626) that the code path ignores; `/token` makes the real one.
*   **`amr` never reaches a token from a code.** `/token` uses
    `create_access_token_with_rbac_for_session` with no methods (`token.rs` 396). The refresh grant
    does the same (926-944). `Session` has no `auth_amr` field, and `SessionStore::create`
    (`sessions.rs` 168) does not write the migration 060 columns. `IdTokenClaims`
    (`crates/common/src/oidc.rs` 130-157) has no `amr` or `acr`; its `auth_time` is "now" (567).
*   **Tokens from SSO carry every seat.** `/token` builds claims from all memberships and global
    roles (`token.rs` 391), and `/switch-org` checks only membership and MFA (`switch_org.rs` 68-93).
*   **`sso::sign_in` does three jobs** (`sso.rs` 1894-1957, with `process_sso_login` 1442-1570 and
    `process_linked_sso_login` 1572-1603): it resolves the account, provisions it (JIT by
    `auto_provision_users`), and creates the session.
*   **Links are not bound to an IdP.** They live on `organization_members.sso_identity` and are found
    by `(org, provider_type, external_id)` (`storage/organizations.rs` 817-836). OIDC `external_id`
    is `"{issuer} {subject}"` (`sso_oidc.rs` 651). A new IdP inherits every link.
*   **SSO links existing accounts by email and keeps their role**, owner included (`sso.rs`
    1442-1470). Whoever controls the connection can sign in as any account on the domain.
*   **Account lookup is split.** Sign-in reads `user_credentials` and falls back to `users.email`
    (`login.rs` 262-289). Only some creation paths write credentials. `find_by_identifier`
    (`credentials.rs` 106) returns one row.
*   **Errors cannot carry a code.** `ApiError` sends its human message as `error`
    (`crates/api/src/error.rs` 27, 125); the web reads `body.error` as a code (`api-helpers.ts`
    372-376). SSO callbacks are browser navigations, so a JSON error is never shown.
*   **`/identify` knows nothing about SSO** (`identify.rs`).
*   **Passkeys are not gated by enforce SSO**: `SignInMethod` has no `Passkey` (`org_sign_in.rs`
    55-62).
*   **Email codes have no purpose.** `EmailOtpService` keys a pending code by request id and a
    per-address pointer (`crates/auth/src/email_otp.rs` 121-122, 296); 12 callers share it.
*   **No self-serve setup, no provisioning, groups unused, no request signing, no proper policy
    write path** (phases B to C).

## Goals

*   An app that starts `/authorize` with `state`, PKCE and `nonce` finishes SSO through the same
    code path as every other sign-in.
*   Tokens from a code exchange and from refresh carry the sign-in's `amr`, `acr` and `auth_time`.
*   An SSO session acts only in its org: no other seats, no platform roles, no `/switch-org` out of
    it without an anchored step-up.
*   Nobody gains an existing account through SSO without an anchored passkey or TOTP, except the
    stated email-code residual for non-privileged accounts.
*   Health never accepts an SSO sign-in.
*   An email on a verified domain with a live connection goes to SSO from `/identify`; existing and
    unknown addresses get the same answer.
*   (B) No connection or domain change governs anyone without an owner's anchored approval.
*   (E) Entra ID and Okta can provision and deprovision; deactivation reaches OpenFGA within 2
    minutes at p95; the directory never touches owners (amended, founder 2 Nov 2026: owners only, as Slack/Okta; it may deactivate every administrator).
*   (D) An IT contact can set up domain, SSO and SCIM without seeing members.
*   (C) SAML connections can sign AuthnRequests.

## Non-Goals

*   SMS features (founder, 29 Oct 2026). Phone-code sign-in stays as it is; A.13 uses it, sends no
    new SMS type, and adds no phone proof.
*   Hard deletion of orgs or of accounts through SCIM.
*   SAML single logout, encrypted assertions, SP key rotation, a Treato second factor after SSO,
    department mappings, SCIM `/Bulk`, sorting, ETags, token expiry; Treato ID as a SCIM client;
    Google Workspace directory sync (Q6); an `/authorize` session across apps and `end_session`
    (Wave 5); the audit-log stream (Wave 4 item 4).
*   Factor-enrolment step-up (entry criterion, built elsewhere).
*   backendgo changes. Where backendgo must react, this document names the hand-off (D12).

## Open Questions

Each has a recommendation used as the default.

*   **Q1. How far does a SCIM deactivation reach?** Recommendation: always suspend the seat and
    revoke the org's sessions; suspend the account only when it is managed, has no other active
    seat, no phone credential, and no Health session or consent.
*   **Q2. Does every provisioned user get a seat?** Recommendation: only while in a mapped group.
*   **Q3. Org MFA with SSO.** Recommendation: satisfied by `idp_mfa` or the connection's owner-approved
    `idp_enforces_mfa` attestation; otherwise SSO is refused for that org. Never satisfies the
    console rule or another org's rule.
*   **Q4. Who may issue a setup link?** Recommendation: owners and platform admins.
*   **Q5. May a group map to `doctor`?** Recommendation: yes, owner with anchored step-up; backendgo
    must confirm prescribing also checks platform `doctor` verification (D12).
*   **Q6. Google Workspace directory sync** is a parity gap for a later wave. **The founder must
    acknowledge it.**
*   **Q7. backendgo hand-offs (D12), founder go needed:**
    *   subscribe to `Organization.Membership.Updated` for the `clinic_members` cache;
    *   refuse requests whose token has `treato.sso_org` for any org but that one, and confirm it
        authorizes org actions from the token's tenants (§A.5). **This is the launch gate:**
        `ENTERPRISE_SSO_ENABLED` stays off in production until backendgo confirms both (§A);
    *   refuse an org-scoped step-up proof (`emergency_access`, `billing_*`) whose `sso_org_id` is
        not the org of the action (§A.5 part 4). This is part of the same launch gate;
    *   push `Security.Alert` events through Knock (§A.11).
*   **Q8. Hospital NAT and `/identify`** (20 a minute per IP). Recommendation: keep, measure.
*   **Q9. DPDP basis for managed accounts.** Lawyer to confirm notice and basis before production.
*   **Q10. Live Entra and Okta checks** need DEV and test tenants in the parity release window.
*   **Q11. `/identify` shows the org's name.** Recommendation: yes.
*   **Q13. Does any production org use SSO today?** One read-only count on DEV and prod
    (`SELECT count(*) FROM organizations WHERE sso_config IS NOT NULL`). It decides whether the
    launch gate pauses a live SSO org. (Anchoring no longer depends on it: existing SSO orgs get
    enterprise start = `created_at`, §A.9.)

(Q12, a phone code as a link proof, is closed: there is no phone proof.)

**Founder-visible decisions taken (29 Oct 2026, delegated):**

*   **Owner break-glass:** the `owner_id` or an Owner seat may sign in with an anchored passkey, or
    a password plus an anchored TOTP, despite enforce SSO. Each use is audited and emailed to every
    owner (§A.12).
*   **Health refuses SSO sessions, with no exception** (§A.8).
*   **Email-code link proof** is allowed for non-privileged accounts with no passkey or TOTP, a
    verified phone notwithstanding (§A.11).
*   **Adding a domain is approval-class**; enforcement covers a new domain only after the owner opts
    it in (B.1).

## Critical User Journeys (CUJs)

### CUJ 1: A doctor signs in to the doctor app through SSO

*   **Given**: Apollo verified `apollo.in`, has a live connection to Entra and enforces SSO. Priya
    is already linked. The doctor app starts `/authorize` with `state`, S256 `code_challenge` and
    `nonce`.
*   **When**: Priya types `priya@apollo.in`.
*   **Then**: `/identify` answers `status: "sso"`. The page stores its OAuth parameters and a
    `flow_id`, goes to Entra, gets a handoff back, exchanges it, and calls `POST /oauth/authorize`.
    The app gets `?code&state`. The ID token has the app's `nonce` and `amr` `["sso","idp_mfa"]`.
    The token names only Apollo, with no platform roles and no other clinic.

### CUJ 2: First SSO sign-in of the owner

*   **Given**: Ravi owns Apollo, with a passkey from before Apollo's enterprise start.
*   **When**: he signs in through SSO for the first time.
*   **Then**: no link exists for this IdP key, so the page shows the fixed proof menu. His passkey is
    anchored, so the link is stored. A password or an email code would not be accepted: he is
    privileged.

### CUJ 3: A staff member with phone and email but no factor

*   **Given**: Kiran, a receptionist, signs in by phone code and has an email `kiran@apollo.in`. No
    passkey or TOTP. Apollo enforces SSO.
*   **When**: Kiran signs in through SSO.
*   **Then**: Kiran is not privileged and has no passkey or TOTP, so an email code to
    `kiran@apollo.in` links the account. (The hospital controls that mailbox and could already sign
    in by email code today; this is the stated residual.)

### CUJ 4: A stranded admin

*   **Given**: Neha has an Admin seat, signs in by phone code, has no passkey or TOTP, and Apollo now
    enforces SSO.
*   **When**: she signs in by phone code.
*   **Then**: her phone was verified before Apollo's enterprise start, so it anchors. The policy
    refuses with `sso_required` and an enrolment-only token. She enrols a passkey with it; the passkey
    is anchored. She then signs in through SSO and proves with it. (A phone attached later with an
    email proof would not anchor, and she would get no token.)

### CUJ 5: The IdP admin signs in as Dr. Priya

*   **Given**: a hostile IdP admin at Apollo can assert `priya@apollo.in`, already linked. Priya also
    owns her own clinic.
*   **When**: they sign in through SSO and call `/switch-org` into Priya's clinic, then try Health.
*   **Then**: `/switch-org`, Priya's clinic's org routes, token exchange and device approval answer
    `403 sso_session_org_bound`. Health answers `403 sso_not_for_health`. Enrolling a passkey,
    attaching a phone or changing the password is refused in the bound session; a passkey enrolled
    in one anyway (legacy) is refused at sign-in. The token carries no platform roles even with
    `ADMIN_MFA_REQUIRED` off.

### CUJ 6: A nurse leaves (phase E)

*   **Given**: the owner made the directory authoritative. Meena is provisioned, in "Ward Nurses"
    (mapped to `nurse`), has a managed account, no other seat, no phone credential, no Health use.
*   **When**: Entra sends `PATCH /Users/:id` with `active` false.
*   **Then**: in one transaction the directory user is inactive, the seat and the account are
    suspended (source `directory`), and the seat key is queued. Her sessions are revoked. The tuples
    go within 2 minutes. Reactivation reverses only what the directory did.

### CUJ 6a: A provisioned nurse's first sign-in (phase E)

*   **Given**: Entra provisioned `anita@apollo.in`; no account held the address, so the directory
    created a managed account.
*   **When**: Anita signs in through SSO.
*   **Then**: the account was created by this directory, so it links without proof and the email is
    marked verified.

### CUJ 7: A forwarded setup link (phase D)

*   **Given**: a setup link email forwarded outside the hospital.
*   **When**: someone opens it.
*   **Then**: they see only "We sent a code to i*******@apollo.in". Ten wrong codes lock the link for
    an hour; they never revoke it.

### CUJ 8: The owner enforces SSO (phase B)

*   **Given**: a live, approved connection tested in the last 30 days, one approved domain with 140
    accounts, no stranded owner.
*   **When**: Ravi switches on Enforce SSO with an anchored passkey step-up.
*   **Then**: the dialog states the 140 accounts and the number of stranded accounts, saves, and
    writes `Organization.Policy.Updated`. With a stranded owner the answer is
    `409 owner_stranded`.

--------------------------------------------------------------------------------

## Technical Plan (Architecture)

```text
 app ──GET /authorize──▶ hosted page ──POST /identify {supports:["sso"]}──▶ status "sso"
                          stores OAuth params + flow_id (sessionStorage)
                       GET /sso/:slug/login?flow_id&login_hint ──▶ IdP ──▶ ACS / OIDC callback
                          resolve → decide → commit   (or 303 /sign-in/sso-confirm#p= for a proof,
                                                        or 303 /sign-in/sso#e=<code> on refusal)
                       /sign-in/sso#h=<handoff> ──POST /sso/handoff──▶ hosted token (amr sso[,idp_mfa], sso_org)
                          initiated=sp, flow_id matches ──POST /oauth/authorize──▶ code ──▶ app ──/token (SSO-bound session)
                          no OAuth params, or initiated=idp ("Continue as") ──POST /web/session
```

### A. SSO fixes and home-realm discovery (commit-level)

**Readiness rule for every phase A commit:** before starting, the implementer re-greps the commit's
call sites (constructors, callers, pinned-column tests, JSON-asserting tests) at the current
`main` and adds whatever this document missed to the commit. The per-commit "Readiness checklist"
in the plan lists what the Round 4 readiness review found; it is a floor, not a ceiling.

**Launch gate (T5, D12).** SSO sign-in in production runs only when `ENTERPRISE_SSO_ENABLED=true`
(default false in production, true in development and on DEV). With it off, `/sso/:slug/login` and
`/sso/:slug/start` answer `303 /sign-in/sso#e=sso_unavailable`. The founder turns it on in
production only after backendgo confirms both: it authorizes org actions from the token's tenants
(the §7.5 seat gate), it refuses a token whose `treato.sso_org` names a different org, and it
refuses an org-scoped step-up proof whose `sso_org_id` is another org (Q7).
Q13's count says whether an org on production uses SSO today and would be paused by the gate.

#### A.0 Error transport

*   `ApiError::coded(status, code, message)` gives the body `{"error": "<code>", "message": "<text>"}`.
    Every other constructor keeps `{"error": "<text>"}`. All new routes in this design use `coded`,
    including `400 {"error":"invalid_proof",...}` and `410 {"error":"proof_pending_expired",...}`.
*   Browser navigations (`GET /sso/:slug/login`, ACS, OIDC callback, IdP-initiated) never answer
    JSON on refusal: `303 /sign-in/sso#e=<public code>`. An unknown slug is also a `303`
    (`sso_not_configured`). Every refusal still goes through `sso::reject` (`sso.rs` ~1958), which
    writes the audit event with the internal reason; the wrappers `saml_acs` and `oidc_callback` map
    the internal `ApiError::code` to a public code with one function, `public_sso_code`:

| Internal codes today (`sso_saml.rs`, `sso_oidc.rs`, `sso.rs`) | Public code |
|---|---|
| `invalid_or_expired_state`, `state_unknown`, `state_wrong_flow`, `state_wrong_organization`, `state_without_request`, `state_unknown_idp_initiated_disabled`, `browser_mismatch`, `code_missing`, `missing_authorization_code` | `sso_invalid_state` |
| `idp_error`, `oidc_provider_error`, `exchange_failed`, `token_exchange_failed`, `id_token_invalid`, `id_token_validation_failed`, `nonce_mismatch`, `saml_validation_failed`, `verification_failed`, `response_too_large`, `unsolicited_with_request_id`, `assertion_replayed`, `saml_assertion_replayed` | `sso_provider_error` |
| `oidc_provider_unavailable`, `replay_guard_unavailable`, `service_unavailable`, `storage_error` | `sso_unavailable` |
| `saml_not_configured`, `oidc_not_configured`, `sso_not_configured`, `saml_config_invalid`, `saml_certificate_expired`, `redirect_uri_invalid`, `saml_idp_initiated_disabled`, `idp_initiated_disabled`, `saml_idp_initiated_unavailable`, `idp_initiated_client_unavailable`, `organization_not_found` | `sso_not_configured` |
| `email_missing`, `saml_email_missing`, `oidc_email_missing`, `sso_subject_missing` (new) | `sso_email_missing` |
| `sso_domain_not_allowed`, `domain_not_allowed`, `no_verified_domains` | `sso_domain_not_allowed` |
| `sso_email_unverified`, `email_unverified` | `sso_email_unverified` |
| `membership_suspended` | `sso_membership_suspended` |
| `account_not_active` | `sso_account_inactive` |
| `user_is_not_a_member`, `user_not_found_and_auto` | `sso_not_member` |
| new codes of this design | themselves |
| anything else | `sso_failed` |

*   The web page maps public codes to text in `web/src/lib/ssoErrors.ts`. JSON-asserting callback
    tests are rewritten to assert the `303` and the fragment (checklist A2).
*   New public codes: `sso_unavailable`, `sso_not_provisioned`, `sso_deprovisioned`,
    `sso_link_unverified`, `sso_link_ambiguous`, `sso_link_paused`, `sso_busy`, `idp_mfa_required`,
    `sso_session_org_bound`, `sso_not_for_health`, `invalid_handoff`, `invalid_proof`,
    `proof_attempts_exceeded`, `proof_pending_expired`, `sso_required`, `sso_failed`.

#### A.1 SSO resumes `/authorize`

`complete_sso_login` is deleted, with its code minter (`sso.rs` ~1726), the literal production
URL, `HOSTED_SSO_CLIENT_ID` and its branch of `is_hosted_sign_in_client` (`session.rs` 112-133).

**Deploy step (commit A8).** Sessions made by the old path are unbound and would keep full claims.
Neither the `start_sso_session` rows nor the app sessions from old SSO codes can be told apart from
other sessions reliably (the codes are gone, and app sessions carry the app's `client_id`). So the
A8 migration revokes every live session with `client_id = 'treato-sso'`, plus every live session of
every user with a membership whose `last_sso_login IS NOT NULL`
(`UPDATE sessions SET is_revoked = TRUE WHERE NOT is_revoked AND (client_id = 'treato-sso' OR
user_id IN (SELECT user_id FROM organization_members WHERE last_sso_login IS NOT NULL)))`). That is
broader than needed and safe; Q13 sizes it. Affected people sign in again.
No app calls `/sso/` directly (checked in the four app repositories, 29 Oct 2026).

1.  **Start.** The hosted page stores its OAuth parameters and a `flow_id` (32 base64url
    characters) in `sessionStorage` and calls `POST /sso/:slug/start {flow_id, login_hint}`, which
    sets the `treato_sso_bind` cookie and answers `200 {"redirect": "<IdP URL>"}`. The email is in a
    JSON body, so it never enters our access logs. `flow_id` must match `^[A-Za-z0-9_-]{16,64}$`;
    `login_hint` must pass `normalize_email`; anything else is ignored. `GET /sso/:slug/login`
    stays for old callers, without `login_hint`. `login_hint` reaches OIDC through
    `openidconnect`'s typed `set_login_hint` (new argument to `UpstreamOidc::authorize_url`,
    `upstream_oidc.rs` 832) and SAML as a query parameter appended after the request is built
    (and after signing, phase C).
2.  **IdP leg.** Unchanged.
3.  **Callback.** resolve, decide, commit (§A.3). The handler creates the handoff secret and a
    browser token before the transaction and sets
    `treato_sso_handoff=<browser token>; Path=/sso/; Max-Age=60; HttpOnly; SameSite=Lax` (+`Secure`
    on https). The transaction stores only the hashes, with the session id and a 60 s expiry. Answer:
    `303 /sign-in/sso#h=<secret>`.
4.  **Handoff.** `POST /sso/handoff {handoff, use: "authorize"|"web_session"}`:
    *   one `DELETE ... WHERE handoff_hash = $1 AND expires_at > NOW() RETURNING *`; cookie hash
        compared in constant time; cookie cleared;
    *   `use = "authorize"` (only for `initiated = "sp"`): answers an access token only (no refresh
        token), which the page spends on `POST /oauth/authorize`;
    *   `use = "web_session"`: in the same transaction, `SessionStore::rotate_refresh_in` gives the
        hosted session a new refresh token (the stored hash is replaced), and the answer carries the
        pair, which the page spends on `POST /web/session`;
    *   body: `{"access_token", "refresh_token"?, "token_type":"Bearer", "expires_in", "initiated",
        "flow_id", "account": {"email_masked", "org_name"}, "replaces_other_account": bool}`.
        `replaces_other_account` is true when the request carries a live `__Host-treato_session`
        cookie for a different user;
    *   anything wrong: `400 invalid_handoff`. Two concurrent consumes: one wins.
5.  **Finish.** `initiated = "sp"` and the stored `flow_id` matches: `use = "authorize"`, then
    `POST /oauth/authorize`. Another `flow_id`: "Sign-in finished in another tab". No OAuth
    parameters: `use = "web_session"`.
6.  **IdP-initiated:** `start_mode` (`sso_saml.rs` ~913) no longer resolves
    `idp_initiated_client_id` to a redirect URI. The handoff has `initiated = "idp"` and no
    `flow_id`, and only `use = "web_session"` is accepted. The page shows "Continue as
    <email_masked> from <org_name>?", names the other account when `replaces_other_account`, and
    calls `/web/session` only on a click. The account page shows "Open <client name>" for the
    configured client, linking to the origin of its first redirect URI.

#### A.2 Session assurance: one source of truth

*   **Sessions.** Migration 060's `sessions.auth_amr`, `auth_acr` and `auth_time` become the only
    record of how a session was signed in, for every session, not only browser sessions. `Session`
    gains `assurance: SessionAssurance { amr: Vec<String>, acr: Option<String>, auth_time:
    Option<DateTime<Utc>> }` and `sso_org_id: Option<Uuid>`; `SESSION_COLUMNS` (`sessions.rs`
    44-58) includes them, and `BrowserAssurance` (47) is replaced by `SessionAssurance`.
    `SessionStore::create` writes them. A migration adds only `sessions.sso_org_id`,
    `org_cap_at` and `org_idle_secs` (the last two for phase B).
*   **Codes.** `AuthorizationCode` gains `amr`, `acr`, `auth_time`, `sso_org_id`
    (`#[serde(default)]`), read and written by `codes.rs` with explicit column lists (not
    `SELECT *`). The existing `authentication_method` and `assurance_level` stay for current readers
    and are derived from them (`amr.first()`, `strong` when `acr` is `urn:treato:strong`, else
    `baseline`). Every code constructor sets the new fields from the session it is minted for
    (§A.5).
*   **Tokens.** `/token` code grant (`token.rs` 196), refresh grant (`token.rs` 773) and
    `POST /refresh` (`refresh.rs` 68) all use
    `create_access_token_with_rbac_for_session_and_assurance` (`jwt.rs` 456), which writes `amr`,
    `acr` and `auth_time` as given, with the session's stored assurance. The ID token gains `amr`
    and `acr` (`IdTokenClaims`, `oidc.rs` 130), and its `auth_time` is the session's, not "now".
*   **Readers of `acr` and `auth_time`.** The commit greps every reader, lists each in its message,
    and checks each compares `auth_time` against a freshness window before trusting `acr`. A reader
    that does not is fixed in the same commit.
*   `discovery.rs` adds `amr_values_supported`.
*   Test: password then TOTP through `/oauth/authorize`, `/token` and both refresh routes gives
    `["password","totp","mfa"]` and `urn:treato:mfa` throughout.

#### A.3 `sign_in` split into resolve, decide and commit

```rust
// crates/api/src/handlers/sso_flow.rs (new)
pub(super) async fn resolve(state, org, config, identity, amr) -> Result<Resolution, ApiError>;
pub(super) fn decide(org: &Organization, r: &Resolution, purpose: &Purpose) -> Decision; // pure
pub(super) async fn commit(state, org, r: &Resolution, d: Decision, out: &mut CommitOutput)
    -> Result<CommitOutcome, ApiError>; // one transaction
```

**Interim shape (commit A5).** A5 only moves code. `Resolution` holds what today's code reads
(the member found by `get_member_by_sso_external_id`, the account found by `users.email`, the
verified domains). `Decision` has `SignIn`, `Provision` and `Refuse`. `commit` still calls the
existing session creation and `complete_sso_login`. A6 adds links and `NeedsProof`; A8 replaces the
session and code with the handoff; phase E adds `LinkWithoutProof`.

**Rules of `decide`** (final, after A8), in order; each keeps today's refusal where one exists:

1.  Org not active or no connection: `sso_not_configured`.
2.  A link for `(org, idp_key, subject)` (§A.4): skip rules 3 and 4, subject to the NameID rule.
3.  Domain gate: the email's domain, through `normalize_domain` (`domain_verification.rs` 390),
    is a verified domain of the org (phase B: and approved); the IdP has not said the email is
    unverified. Else `sso_domain_not_allowed` or `sso_email_unverified`.
4.  Account: `find_accounts_by_email` (§A.4). One account with a verified source: `NeedsProof`.
    Only unverified sources: `sso_link_unverified`. Several accounts: `sso_link_ambiguous`. None:
    `auto_provision_users` on (and no authoritative directory, phase E) → `Provision`; off →
    `sso_not_member`.
5.  Account status (`users.status`): not `active` → `sso_account_inactive`.
6.  Seat in this org: suspended → `sso_membership_suspended`. No seat: `auto_provision_users` on →
    the sign-in (or the proof that precedes it) creates a seat with the default role (never owner
    or admin, refused by A15's guard), audited as `Organization.Membership.Updated`; off →
    `sso_not_member`. This is today's behaviour (`sso.rs` 1452-1491, 1578-1593) and the test
    `the_email_is_required_and_a_suspended_member_is_refused` keeps passing with the public codes.
7.  Org MFA (Q3): `idp_mfa` or the connection's attestation, else `idp_mfa_required`. A no-op until
    A8 brings `idp_mfa`; the attestation field arrives in phase B and reads as false until then.
8.  Otherwise `SignIn`.

For `NeedsProof`, rules 5 to 7 run after the proof (§A.11). A token for an SSO session with no seat
carries `treato.sso_org` and no tenants and no `active_org`: it can act nowhere.

`commit` runs in one transaction with `_in` store variants (A3): `SessionStore::create_in`,
`rotate_refresh_in`, `SsoLinkStore::insert_in`, `SsoHandoffStore::insert_in`,
`UserStore::create_in`, `CredentialStore::create_in`, `OrganizationStore::add_member_in` and
`update_member_in` (today `add_member` and `update_member` open their own transactions,
`organizations.rs` 765 and 838). Audit events follow the commit through `record_event`.
`Provision` creates a managed account (`users.managed_by_org_id`, A6) with an email credential
(`is_verified = false`), the default-role seat and a link (`linked_via = 'provisioned'`).

#### A.4 IdP key, subject, links and account lookup

| Protocol | `idp_key` | `subject` |
|---|---|---|
| SAML, id attribute mapped | `saml|<idp_entity_id>|attr:<attribute name>` | the attribute's first value, trimmed; **missing: refuse `sso_subject_missing`** (today it falls back to the NameID, `sso_saml.rs` ~724; that fallback is removed) |
| SAML, no id attribute | `saml|<idp_entity_id>|nameid` | the NameID, trimmed |
| OIDC | `oidc|<issuer>|<client_id>` | `sub` |

*   **NameID reassignment.** `sso_links` stores `name_id_format`. When it is
    `emailAddress` or `unspecified` (a value an IdP may reassign), a link matches only if the
    asserted email equals a verified email of the linked account; otherwise the sign-in becomes
    `NeedsProof` (privileged or not). **Exception:** for an account whose `users.managed_by_org_id` is this
    connection's org, its emails count as verified for this rule only (the asserted email must
    still equal one of them); §A.3 provisions an unverified email, and under the default
    `emailAddress` NameID every provisioned account would otherwise fail its second sign-in. Any
    other account still needs a verified email. The SAML wizard recommends a `persistent` NameID or an
    immutable id attribute (Entra object id, Okta user id).
*   **Table** (A6 migration): `sso_links (organization_id → organizations ON DELETE CASCADE,
    idp_key, subject, name_id_format, user_id → users ON DELETE CASCADE, linked_at, linked_via)`,
    primary key `(organization_id, idp_key, subject)`, unique `(organization_id, idp_key,
    user_id)`. CASCADE on the org matches the test cleanup that deletes orgs
    (`organizations.rs` 403-409); the product never deletes orgs. Also `users.managed_by_org_id
    UUID REFERENCES organizations(id) ON DELETE SET NULL`.
*   **Copy of today's links** (same migration): as in revision 4 (SAML and OIDC `INSERT ...
    SELECT ... ON CONFLICT DO NOTHING`, OIDC rows filtered by the live issuer and prefix-stripped),
    with one more condition: **only accounts that are not privileged** (no Owner or Admin seat, not
    `owner_id` of any org, no `user_global_roles`, `users.role` is `user`). Privileged accounts prove
    on their next SSO sign-in. Skipped rows are counted in a `NOTICE`; the upgrade test checks the
    counts.
*   **Account lookup.** `CredentialStore::find_accounts_by_email(normalized) -> Vec<AccountMatch>`
    with `AccountMatch { user_id, status: UserStatus, verified: bool, via_credential: bool,
    via_legacy_email: bool }`:

```sql
SELECT a.user_id, u.status, bool_or(a.verified) AS verified,
       bool_or(a.src = 'credential') AS via_credential, bool_or(a.src = 'legacy') AS via_legacy_email
FROM (SELECT user_id, is_verified AS verified, 'credential' AS src FROM user_credentials
       WHERE credential_type = 'email' AND identifier_normalized = $1 AND detached_at IS NULL
      UNION ALL
      SELECT id, email_verified, 'legacy' FROM users WHERE lower(email) = $1) a
JOIN users u ON u.id = a.user_id
WHERE u.status <> 'deleted'
GROUP BY a.user_id, u.status;
```

    A3's migration adds `CREATE INDEX idx_users_email_lower ON users (lower(email))`.
*   **Erasure:** `sso_links` and `sso_link_pending` join `ERASED_TABLES`. `sso_handoffs` has no
    `user_id`; the `sessions` cascade removes its rows.

#### A.5 Binding enforcement for SSO-bound sessions

One rule: **a session with `sso_org_id = O` acts only in org O, and only with what the IdP proved.**
It is enforced in four places. The second is **deny by default**, so a route nobody thought about
is refused, not open.

**1. Claims.** `claims::build_treato_claims_for_session(state, user_id, binding: &SessionBinding,
active_org)` is the only public claim builder. `build_treato_claims` and
`build_treato_claims_with_org_type` become private to `claims.rs`. `SessionBinding { session_id:
Option<Uuid>, sso_org_id: Option<Uuid> }`; `SessionBinding::none()` exists only for machine tokens
(client credentials). With `sso_org_id = Some(O)`: `global_roles` empty, `tenants` only O (if the
seat is active), `active_org` O or none, `mfa_enabled` false, and `TreatoClaims.sso_org = Some(O)`
(`treato.sso_org`). Every one of today's callers moves to it: `token.rs` (3), `refresh.rs`,
`token_exchange.rs`, `device.rs`, `switch_org.rs`, `login.rs`, `email_otp.rs`, `otp.rs`, `phone.rs`
(2), `passkey_login.rs`, `profile.rs`, `register_email.rs`, `social.rs`, and the tests.

**2. Requests: deny by default.** On the bearer path, `auth_middleware` already loads the session
by `sid` (`middleware.rs` ~105). On the cookie path, `resolve_browser_session` (`web_session.rs`
227-291) today returns only the user and claims; it now also returns the session's `sso_org_id`
(in `BrowserAuth`), and `admin_middleware` (~406) uses the same result. Both paths insert
`SessionBinding` as an extension and set a task-local `SSO_BINDING` (as they set
`BROWSER_SESSION`). Then `finish_authenticated` (`middleware.rs` ~282),
which every request behind `auth_middleware` passes through, applies one check to a bound session,
using the matched route template (`MatchedPath`, never the raw URI) and method:

1.  The template has an `:org_id` segment whose value is not O: `403 sso_session_org_bound`.
2.  Otherwise the route's declared policy decides (below); a route with policy `Refuse`, or no
    declaration, or no `MatchedPath`, is `403 sso_session_org_bound`.
3.  **Declared route-policy table.** Protected routes are declared once, in
    `crates/api/src/route_policy.rs`: `PROTECTED_ROUTES: &[RouteDecl { method, path, bound:
    BoundPolicy }]`, with `BoundPolicy` one of `Allow`, `AllowBoundView` (the handler serves a bound
    view, below), `AllowInOrg` (only for org O, with the handler's seat checks and the people limits
    below), and `Refuse`. `routes.rs` registers protected routes through a small `ProtectedRoutes`
    builder (`.get(path, handler)`, `.post(...)`, `.put(...)`, `.delete(...)`) that records each
    `(method, path)`. At boot the server compares the recorded set with the table and refuses to
    start on any difference. The test builds the same router and asserts the same equality (axum
    0.7 cannot list its routes, so the builder's record is the source). `finish_authenticated`
    looks the policy up by `(method, MatchedPath)`. Adding a route without declaring its bound
    policy stops the server from starting.

**Allowed for a bound session** (the table's non-`Refuse` entries; everything else is refused):

| Method and route | Policy | Bound behaviour | Test |
|---|---|---|---|
| `GET /profile` (`profile.rs` 62-147) | `AllowBoundView` | redacted: name, the email that matched the IdP, and org O only; no phone, recovery email, `linked_social`, other tenants or security settings | bound profile has none of those fields |
| `GET /sessions` (`security.rs` 146-214) | `AllowBoundView` | lists only sessions with `sso_org_id = O` | a Health session of the same user is not listed |
| `DELETE /sessions/:id` (`security.rs` 217-248) | `AllowBoundView` | only a session with `sso_org_id = O`; any other id answers `404` | revoking a Health session id is `404` and it stays live |
| `GET /account/sso-links` | `AllowBoundView` | only the link for O | another org's link is not listed |
| `POST /switch-org` | `Allow` | same org only; other orgs refused unless widened (minter table) | as in the minter table |
| `GET /organizations` (`list_user_organizations`; the web calls it, `api.ts` 762, `api-helpers.ts` 1064) | `AllowBoundView` | filtered to O | only O listed |
| `GET /account/legal/pending` | `Allow` | the person's pending notices (DPDP) | returns pending notices |
| `POST /account/consents` (`consents.rs` 298-300) | `AllowBoundView` | only the terms purpose; any other purpose `403 sso_session_org_bound` | terms accepted; marketing refused |
| `POST /account/step-up/passkey/start`, `POST /account/step-up` | `AllowBoundView` | only `sso_session_widen` (anchored passkey or TOTP) and the org-scoped purposes of part 4; person-scoped purposes refused | widen with anchored passkey works; `password_change` refused |
| `POST /sso/reauth/start`, `POST /account/step-up/reauth/claim` (commit A13a) | `Allow` | IdP re-authentication for org-scoped purposes (part 4) | as in A13a |
| `POST /authorize/consent` | `Allow` | the code it mints is bound (minter table) | bound code |
| `GET /organizations/:org_id`, `.../members`, `.../tree`, `.../scopes`, `.../invitations`, `.../domains`, `.../sso` | `AllowInOrg` | org O reads; the handler's seat check stays | reads in O allowed, in another org `403` |
| `POST /organizations/:org_id/invitations`, `.../invitations/bulk`, `.../invitations/:invitation_id/resend`, `DELETE .../invitations/:invitation_id`, `POST /organizations/:org_id/members`, `PUT .../members/:user_id`, `PUT .../members/:user_id/roles`, `DELETE .../members/:user_id` | `AllowInOrg` | org O people management with the **people limits** below | see the people-limits rows |

**People limits for a bound session in org O** (checked in the handlers, through one helper
`sso_binding::people_limits(binding, target, roles)`; each is a named refusal,
`403 sso_session_org_bound`):

| Handler | Refused when | Test |
|---|---|---|
| Invitation create and bulk (`plan_invitations`, `organizations.rs` 753-766) | any requested role is owner or admin, or a template role whose scopes include `org:members:write` or `org:settings:write` | inviting as admin refused; as `nurse` allowed |
| Invitation resend (`organizations.rs` ~930-951, which returns the token) | the invitation carries such a role | resend of an admin invitation refused |
| `set_member_roles` (`organizations.rs` 655-710) | the new set contains such a role, or the target holds an Owner or Admin seat or is `owner_id` | granting `owner` refused; changing an admin's roles refused |
| `update_member_role` (`sso.rs` 1232-1278) | the new role is Admin or Owner, or the target holds an Owner or Admin seat or is `owner_id` | promoting to Admin refused; demoting a co-owner refused |
| `add_member` (`sso.rs` ~976) | the requested role is owner or admin, or a privileged-scope template role | adding as admin refused |
| `remove_member` (`sso.rs` 1289-1341) | the target holds an Owner or Admin seat or is `owner_id` | removing a co-owner refused |
| Invitation revoke | the invitation carries such a role | revoking an admin invitation refused |

(The same weaknesses for everyone, owner by invitation and admins removing or demoting co-owners,
are being fixed separately by the server agent; that fix is an entry criterion of commit A7.)

**Refused for a bound session, by name** (all unlisted; named here because the reviews found them):

| Route or handler | Refusal | Test |
|---|---|---|
| `PUT /organizations/:org_id` (`sso.rs` `update_organization` 317/326) | not listed: refused even in O | bound session, O: `403` |
| `DELETE /organizations/:org_id` (`archive_organization` 406, 420-427) | refused | as above |
| `DELETE /organizations/:org_id/sso` (`remove_sso` 501/518), SSO configure and refresh routes | refused | as above |
| `POST /organizations/:org_id/leave` (`org_admin.rs` `leave` 305) | refused | as above |
| `POST /organizations/:org_id/transfer-ownership` (`org_admin.rs` 355/363) | refused | as above |
| `POST /organizations/:org_id/children`, `/jit`, `/audit`, `/audit/export`, `/domains` writes | refused | one test for the group |
| Another org's `add_member` (976/986), `update_member_role` (1232/1243), `remove_member` (1289/1296) | rule 1 (`:org_id` ≠ O) | one test each |
| `POST /organizations` (create an org) | refused | `403` |
| `POST /organizations/invitations/:token/accept` | refused: a bound session cannot join another org | `403` |
| `POST /credentials`, `PUT /credentials/:id/primary`, `DELETE /credentials/:id` (`credentials.rs` 79-190) | refused (Blocker 2: an unverified identifier added here was later verified by a code sign-in) | `403` |
| `POST /social/link` (`social.rs` 1408), `DELETE /social/accounts/:provider` | refused | `403` |
| `/sessions/revoke-all`, `/v1/sessions/revoke-others` | refused (would end the person's other, unbound sessions) | `403` |
| `POST /account/consents` for any purpose but terms, and `DELETE /account/consents/:purpose` | refused | `403` |
| `GET /account/export`, `POST /account/rights-requests` | refused (bulk personal data) | `403` |
| `DELETE /apps/:client_id` | refused | `403` |
| Factor routes (`/2fa/*` writes, `/passkey/promote`, `/v1/security/passkey-enrollments*`), `/password`, `/phone/*`, `/account/email/change*`, `/recovery/contacts*`, `/merge/*`, `/account/api-keys*`, `/account` delete, `/v1/security/deletion-*`, `/account/devices*` writes, `/groups*` | refused | one test per group |

**Routes authenticated outside `auth_middleware`** read the binding themselves:

| Site | Rule | Test |
|---|---|---|
| `require_user_subject` (`handlers/mod.rs` 318) | returns `(User, SessionBinding)`; requires a `sid` and a live session; the callers decide. Impersonation (`impersonate.rs` 843), whose tokens have no `sid`, uses an explicit `require_user_subject_without_session` | unit tests of both helpers |
| Social and upstream `mode=link` starts (`social.rs` 825, `upstream.rs` 287) | bound: refused | refused for social and upstream |
| Device approval (`device.rs` 624, 700) | bound: refused | refused |
| `authorize_with_token` (`authorize.rs` 320) | copies the binding into the code, and refuses Health for a bound session (§A.8) | SSO's own `/oauth/authorize` resume still works; Health refused |

**Test rule.** One test per handler named in the tables above (allowed, people limits, refused,
outside the middleware), each with a bearer session and a bound cookie session; one test that calls
a route declared `Refuse` (for example `GET /security-score`) with a bound session and expects
`403 sso_session_org_bound`; and the route-policy equality test, so a new route cannot ship
undeclared.

**3. Minters.** Every code or token minter reads the binding of the session it mints from and
either carries it or refuses.

| Site | Rule | Test |
|---|---|---|
| `/token` code grant (`token.rs` 196) | the new session copies `code.sso_org_id`; claims through the wrapper | SSO code gives a token with one tenant and `treato.sso_org` |
| `/token` refresh grant (`token.rs` 773) | claims from the session's binding | refresh of a bound session stays bound |
| `POST /refresh` (`refresh.rs` 68, 156-180) | same; keeps the session's `amr` | as above, plus `amr` survives |
| Token exchange (`token_exchange.rs`) | refuses a subject token with no `sid`, and one whose session is bound: `403 sso_session_org_bound` | both refused |
| Device grant: approval (`device.rs` 462) and token (`device.rs` 128) | a bound session cannot approve a device code: `403 sso_session_org_bound` | refused |
| `authorize_with_token` (`authorize.rs` 305) | requires `claims.sid`; loads the session (live, not revoked, same user); copies its `sso_org_id` and assurance into the code; Health refused when `session.sso_org_id` is set | no-`sid` token refused; bound session's code is bound |
| Consent: `authorize_consent` (`authorize.rs` 634) and `generate_auth_code` (852) | loads the session by `sid` (cookie or bearer) and copies `sso_org_id` and assurance | consent code of a bound session is bound |
| `/switch-org` (`switch_org.rs` 93, 160) | other org: `403 sso_session_org_bound` unless widened; same org: token through the wrapper, still bound | both |
| `exchange_health_code` (`token.rs` 1137) | refuses a code with `sso_org_id` | refused |
| Org routes guard: `access_for`, `require_member`, `require_manage` (`organizations.rs` 104-162), `require_org_admin`, `require_domain_admin` (`sso.rs`) | with binding O and a target org other than O: `403 sso_session_org_bound` before any membership read | one test per guard |
| `list_user_organizations` (`sso.rs` 476) | filtered to O | only O listed |
| Account-security writes | refused by the deny-by-default check (part 2) | tests in part 2 |
| `console_power` (`console_guard.rs` 114) and `admin_middleware` | false and `403` for a bound session, **whatever `ADMIN_MFA_REQUIRED` says** | tested with the flag off |
| `passkey_login` (`passkey_login.rs`) | refuses any passkey with `enrolled_sso_org_id` set, for every client (A11) | refused, including for Health |
| `POST /web/session` | the browser session keeps `sso_org_id`; the cookie path builds claims through the wrapper | bound browser session stays bound |

**4. Step-ups for a bound session.**

*   **Person-scoped purposes** (`password_change`, `email_change`, `phone_change`, `passkey_change`,
    `mfa_change`, `account_delete`, `health_data_export`, `revoke_other_sessions`, and the console
    purposes) stay refused for a bound session.
*   **Org-scoped purposes** (`emergency_access`, `billing_cancel`, `billing_refund`, and later org
    approvals) are allowed, so SSO staff keep clinical and billing step-ups. The proof row records
    `sso_org_id = O` and the method. It is minted by an anchored passkey or TOTP, or by **fresh IdP
    re-authentication** (commit A13a, below), which managed accounts can always use.
    `/internal/step-up/consume` returns the proof's `sso_org_id`, and backendgo must refuse a proof
    whose `sso_org_id` is not the org of the action (D12, Q7).
*   **IdP re-authentication (commit A13a).** `POST /sso/reauth/start {purpose, return_to}` (bound
    session; org-scoped purposes only; `return_to` a same-origin path) creates an `sso_login_states`
    row with `purpose = 'reauth'`, the session id and the step-up purpose, and answers
    `{redirect}`. SAML: the AuthnRequest has `ForceAuthn="true"` (samael's `AuthnRequest.force_authn`,
    `schema/authn_request.rs` 42). OIDC: `prompt=login` and `max_age=300`. The callback verifies the
    response as for sign-in, then requires the same IdP key and subject as the session's link, and
    freshness: SAML `AuthnInstant` (samael `AuthnStatement.authn_instant`; `VerifiedSamlIdentity`
    gains it) or the OIDC `auth_time` claim (required when `max_age` is sent) no older than 5
    minutes; an IdP that ignores the request and returns an old instant is refused
    (`idp_reauth_not_fresh`). It creates no session. It mints the proof (method `idp_reauth`) and
    stores it under a single-use claim id, then answers `303 <return_to>#reauth=<claim id>`; the
    page calls `POST /account/step-up/reauth/claim {claim}` from the same session to receive the
    proof. Limits: 10 re-auth starts per session per hour. Audit
    `Organization.Sso.ReauthStepUp` (mapped to `Security.Alert`).
*   **Widening.** `/switch-org` accepts a step-up for purpose `sso_session_widen`, minted only by
    an anchored passkey or anchored TOTP (§A.9) through the account-proof helper of §A.11, never by
    IdP re-authentication (the IdP cannot vouch for the person outside its org). After widening the
    session is unbound, so part 2 no longer applies. Spending it calls
    `SessionStore::clear_sso_binding_in(session_id, method)`, which sets `sso_org_id` to NULL and
    appends the method to `auth_amr`, in one transaction with the spend.

**Not covered here, and why:** backendgo reads its own seat data in places; that is the D12 launch
gate above, not something treato-auth can enforce.

#### A.6 IdP MFA

`idp_mfa` is recorded when the OIDC ID token's `amr` contains `mfa` (Entra v2 ID tokens omit `amr`
unless the IT team adds it as an optional claim; the wizard says so), or the SAML attribute
`http://schemas.microsoft.com/claims/authnmethodsreferences` contains
`http://schemas.microsoft.com/claims/multipleauthn`, or the `AuthnContextClassRef` is in the
connection's `mfa_context_classes` (a phase B field; empty until then). `VerifiedSamlIdentity`
gains `authn_context_class_ref`. `sso` and `idp_mfa` have no class in `amr::class_of`, so they
never make a session multi-factor; a test asserts `factor_classes(["sso","idp_mfa"]) == 0`.
`require_org_mfa(state, org_id, amr, sso_org_id)` (`mfa_policy.rs` 352) accepts `idp_mfa` only when
`sso_org_id == org_id`.

#### A.7 SSO hosted tokens

Built with `create_access_token_with_rbac_for_session_and_assurance`: `acr` none, `amr` `["sso"]` or
`["sso","idp_mfa"]`, `auth_time` now, claims through the wrapper. `start_sso_session`
(`sso.rs` 1619) is replaced by commit's session insert (lifetime class web, `client_id` none).

#### A.8 Health refuses SSO

`authorize_with_token` checks the loaded session: `form.client_id == HEALTH_CLIENT_ID` and
`session.sso_org_id` set → `403 sso_not_for_health`, before the Health step-up check.
`exchange_health_code` refuses a code with `sso_org_id`. There is no exception. The hosted page
does not send `supports: ["sso"]` for Health.

**Health email-code sign-in on SSO domains.** Applying the founder's 28 Oct rule (an org's sign-in
policy covers every account on its verified domain): Health's email-channel sign-in
(`health_otp.rs` ~400 send, 612-642 verify) refuses an address whose normalised domain is a verified
domain of an active org with a live connection: `403 {"error": "health_use_phone", "message": "Sign
in to Treato Health with your phone number"}` (`ApiError::coded`), checked at send (no code is
mailed) and again at verify. The Health app shows the phone sign-in. This closes the path where the
hospital mailbox reaches Health by email code. **Health passkeys:** Health's own passkey enrolment
(`health_passkey.rs` 211-216) records provenance like any other (§A.9), and `passkey_login` refuses
passkeys enrolled in a bound session for Health too, so an IdP admin cannot reach a strong Health
session through a passkey (`passkey_login.rs` 541-618).

#### A.9 Factor and phone provenance; anchoring

**Recorded** (A11 migration):

*   `passkeys` (both insert paths: `passkey.rs` 223 and `health_passkey.rs` 215): `enrolled_amr`,
    `enrolled_sso_org_id`, `enrolled_via_factor`, `enrolled_via_enrol_token`.
*   `users` (TOTP enable, `totp.rs`): `totp_enrolled_at`, `totp_enrolled_amr`,
    `totp_enrolled_sso_org_id`, `totp_enrolled_via_factor`, `totp_enrolled_via_enrol_token`.
*   **Phone credentials** (`user_credentials` rows of type `phone`): `attached_amr`,
    `attached_sso_org_id`, `attached_proof` (`sms_signup`, `password`, `phone`, `email`, `none`,
    `legacy`), written by phone sign-up (`otp.rs`, `phone.rs` ~460), phone attach
    (`phone_attach.rs`, whose proof may be an email code, lines 8-17), the console contact change,
    and `add_credential` (`handlers/credentials.rs` 79-190), which writes `attached_proof = 'none'`
    with the session's `amr` and `sso_org_id`. The column **defaults to NULL**; the migration sets
    `legacy` only on phone rows that exist when it runs. **NULL never anchors.** Verifying a
    credential later by a code sign-in (`otp.rs` 512-515, `email_otp.rs` 120-125 and 313-315,
    `health_otp.rs` 620-633) marks it verified but **never changes** its `attached_*` columns, so an
    identifier added without proof cannot become anchoring by being used.
*   `sessions.auth_factor_ref`: `passkey:<credential id hex>`, `totp`, or `phone:<credential id>`,
    set by passkey sign-in, TOTP second factor and phone-code sign-in.
*   `organizations.enterprise_started_at`, set (if NULL) in the same transaction as the org's first
    SSO configuration save (later: first draft or setup link). **Backfill: orgs that already have
    `sso_config` get their `created_at`**, so nothing their old connection could have influenced
    counts as anchored. (This replaces revision 4's `NOW()` backfill.)
*   `health_otp.rs` ~410 records `sms` for the email channel; it is fixed to record `email_otp`.
*   The "migration time" used for legacy rows is the A11 migration's `installed_on` in
    `_sqlx_migrations`, read once at startup.

**`is_anchored(factor, org)`** (`handlers/factor_anchor.rs`):

1.  Not anchored if `enrolled_sso_org_id` (or `attached_sso_org_id`) is set, or the enrolling
    session's `amr` contains `sso`, `email_otp`, `magic_link` or `fed`.
2.  Anchored if enrolled strictly before the org's enterprise start. A legacy TOTP (NULL date) or
    legacy phone counts as enrolled at the A11 migration's `installed_on`, which is before any
    enterprise start set later, and after every backfilled start (those are `created_at`).
3.  Anchored if enrolled with the enrolment-only token (§A.13).
4.  Anchored if the enrolling session's `auth_factor_ref` names a factor anchored for this org,
    checked recursively (depth 8; missing means not anchored). A phone is such a factor only if it
    **anchors**: `legacy` and verified before the enterprise start, or attached in an anchored
    session with `attached_proof` in `sms_signup`, `password` or `phone`. `email`, `none` and NULL
    never anchor.
5.  Otherwise not anchored. Backup codes are never factors here.

Factor-enrolment step-up (entry criterion) and the §A.5 refusal of enrolment from bound sessions
close the remaining "enrol, then prove" paths.

#### A.10 Email codes have a purpose

Only five handlers use `EmailOtpService`: `email_otp.rs` (`sign_in`), `register_email.rs`
(`sign_up`), `reauth.rs` (`reauth`), `recovery_ladder.rs` (`recovery`), `health_otp.rs`
(`health_sign_in`), plus the new `sso_link` (§A.11) and, later, `setup_link` (phase D). The other
callers named in revision 4 send SMS and are unchanged. `send_otp(email, name, purpose)` and
`verify_otp(request_id, email, code, purpose)` store and check the purpose; the per-address pointer
is `email_otp_email:<purpose>:<address>`; `find_pending_by_email` takes the purpose. The subject
line comes from a per-purpose table; if `EmailService` has no generic send, the commit adds
`send_code(to, subject, code)`. The failing-first test uses `/email/otp/verify`.

#### A.11 The first-link proof

*   **Pending link** (A13 migration): `sso_link_pending (id_hash PK, browser_hash, organization_id,
    user_id, idp_key, subject, name_id_format, amr, initiated, flow_id, identity JSONB,
    otp_request_id, created_at, attempts, expires_at)`; 600 s. Its cookie is
    `treato_sso_handoff` with **`Max-Age=600`** (the pending row's life). A successful verify sets a
    fresh `Max-Age=60` handoff cookie for the handoff it returns.
*   **Fixed menu**, the same for everyone: passkey, authenticator app, email code. The page always
    shows the help text for people who cannot use any of them (the enrolment paths), so the server
    never answers a code that reveals the account's state.
*   `POST /sso/link/passkey-options {pending}`: discoverable options, empty allow list, user
    verification `required`. `POST /sso/link/email-code {pending}`: always `202 {"sent": true}`;
    sends only when eligible.
*   `POST /sso/link/verify {pending, method, proof}` → `200 {handoff}`, or `400 invalid_proof` for
    every wrong, unavailable or ineligible proof, `410 proof_pending_expired`,
    `429 proof_attempts_exceeded`, `503 sso_link_paused`.

| Method | Accepted when |
|---|---|
| Passkey | verifies through `passkey_login::verify_discoverable` with user verification; user handle equals the pending `user_id`; `is_anchored` |
| TOTP | `TotpService::verify` with `totp_last_step`; `is_anchored`; errors map to `invalid_proof` |
| Email code | the account is not privileged and has no passkey and no TOTP (a verified phone does not bar it); purpose `sso_link` |
| Password, backup code, phone code | never |

*   **Limits** (own counters in Dragonfly through `AdminRateLimiter::named`, never the `reauth`
    budget or the sign-in lockout):
    *   5 failures per pending link;
    *   10 failures per account per hour;
    *   **20 failures per account per 30 days**: after that, link proofs for the account stop until
        the holder confirms from an unbound session on their account page ("Allow SSO linking
        again"); this caps a year-long TOTP guess at 240 tries, about 0.02 %;
    *   20 attempts per IP per 10 minutes;
    *   50 failures per org per hour pauses the org's proofs for an hour.
    *   Owners see the account's 30-day failure count on the org's people page, and a banner while
        the org is paused (`GET /organizations/:org_id/sso/link-status`, owners and admins).
*   **After success**, in one transaction: insert the link, delete the pending row, run rules 5 to
    7 of §A.3 (status, seat with JIT, MFA), then create the session and handoff. A concurrency test
    covers two simultaneous verifies of one pending link.
*   **Account-proof helper.** `step_up::spend_account_proof(state, user, session, purpose)` is new.
    Unlike `spend_proof` (console-only, a no-op when `console_step_up_required` is false), it never
    switches itself off. For the anchored purposes (`sso_session_widen`, and phase B's approval
    purposes), `complete_step_up` (`step_up.rs` 265-319) records the method on the proof row and
    refuses to mint the proof unless the method is passkey or TOTP and the factor `is_anchored`
    for the org named in the request.
*   **Alerts.** New `HookEvent::SecurityAlert` (`"Security.Alert"`). Payload:
    `{"alert": "<kind>", "user_id", "organization_id", "at", "method"?, "ip_country"?}`, never an
    email, name or IdP value. Kinds: `sso_link_added`, `sso_proof_failed`, `sso_link_proofs_paused`,
    `owner_break_glass`, `sso_link_removed`, `sso_links_deleted`, `sso_session_widened`. backendgo
    pushes them through Knock (D12, Q7). Email goes to the account's non-org addresses only, with a
    new `EmailService::send_security_notice` template; break-glass and pauses also email every
    owner (`send_owner_security_notice`).

**Email-code residual.** For a non-privileged account with no passkey or TOTP, whoever controls its
address at the hospital domain can link it by email code. That mailbox can already sign in to it by
email code today, so SSO adds no reach.

#### A.12 Passkeys obey enforce SSO; owner break-glass

*   `SignInMethod` gains `Passkey` and `Ldap` (LDAP is governed like a password).
    `passkey_login_finish` and `login_ldap` call `require_org_sign_in` before issuing tokens.
*   With `allow_password_login` on (the IdP-outage fallback), passkeys are allowed too: a passkey is
    stronger than the password the org already accepts.
*   **Break-glass:** if the account is the governing org's `owner_id` or holds an Owner seat there,
    a sign-in with an anchored passkey, or a password followed by an anchored TOTP, is allowed
    despite enforce SSO. It writes `Organization.Sso.OwnerBreakGlass`, sends `Security.Alert`
    (`owner_break_glass`), and emails every owner. The session is normal (not bound).
*   **Ships only with A15** (legacy PUT guard), so an org admin cannot enforce SSO over an owner
    who has no break-glass credential.

#### A.13 Enrolment-only token for stranded phone-code users

When a **phone-code** sign-in is refused with `sso_required`, the account has no anchored passkey
or TOTP for the governing org, and **the phone used anchors** (§A.9 rule 4), the refusal adds
`"enroll_token": "sso_enroll:<43 base64url>"`. It lives in Postgres `temp_data` like
`ENROLL_PREFIX` (`mfa_policy.rs` 56), 10 minutes, single use (consumed with `delete_temp`).

*   A separate resolver, `resolve_sso_enrolment_token`, beside `resolve_enrollment_token`
    (`mfa_policy.rs` 257, which accepts UUID tokens only), returns
    `EnrolmentScope { kind: SsoAnchored, user_id, first_factor: "phone:<credential id>" }`.
*   `middleware.rs` (~239-267) routes `sso_enroll:` tokens to it, only on the passkey and TOTP
    enrolment routes of `is_enrollment_route` (`mfa_policy.rs` 242), even under enforce SSO.
*   Enrolment handlers take `Option<Extension<Claims>>` and an `Option<EnrolmentScope>`; with the
    scope they set `enrolled_via_enrol_token = true` and `enrolled_via_factor` to the first factor.
*   It never yields an access token. A concurrency test spends one token twice. No new SMS is sent.

#### A.14 Home-realm discovery

*   `/identify` body gains `supports: ["sso"]`; only such callers see changes. The hosted page sends
    it except for Health.
*   Email identifiers: `normalize_domain`, then `governing_org_for_domain` (two indexed reads). Live
    connection: `sso_config` present (phase B: approved, and domains approved).
*   With `supports` and a live connection: `status: "sso"` for every address; `password_set` and
    `passkey_available` omitted; `otp_channels: []`; `default_channel: "email"`; methods as in
    revision 4 (not enforced: `sso` plus every email method the sign-in experience enables;
    enforced: `["sso"]`; enforced with password fallback: `["sso","password","passkey"]`).
*   Phone identifiers are not routed.

#### A.15 Legacy PUT guard (minimal B5, before A.12 ships)

`PUT /organizations/:id` (`sso.rs` 315-400) keeps merge semantics and refuses changes to
`enforce_sso`, `allow_password_login` and `auto_provision_users` unless the caller is an owner (Owner
seat or `owner_id`) or a platform admin with console power (`403 owner_required`), and refuses a
stored `default_role` of owner or admin. Turning `enforce_sso` on is refused while any owner is
**stranded**: has neither an anchored passkey nor password plus anchored TOTP for the org, links
ignored (`409 owner_stranded`, with the count). The console's dialog for this field ships in the
same commit. Phase B's policy route replaces this with the full checks.

#### A.16 SSO rate limits and the pending cap

`/sso/:slug/login` today sits in the `auth` tier through its path; the ACS and callback are in
`general`. SSO start (`GET` and `POST`), ACS, OIDC callback and `/sso/handoff` move to an `sso` tier
(`AdminRateLimiter::named("sso", 120, 60)`, per IP), and anonymous starts also count per org
(`AdminRateLimiter::named("sso_org", 1200, 60)`, key = org id). **Pending cap:** each start does
`INCR sso_pending:<org>:<10-minute bucket>` in Dragonfly (TTL 20 minutes); above 20,000 the start
answers `303 #e=sso_busy` (JSON `503 sso_busy` for `POST /start`), increments
`sso_start_capped_total{org}`, and emails the platform team at most once an hour. Phase B exempts
authenticated test starts.

#### A.17 Links end with the relationship

*   `GET /account/sso-links`; `DELETE /account/sso-links/:org_id` (account step-up
    `sso_link_remove`, through `spend_account_proof`; from an unbound session or a widened one).
    Page: the account Security page (`web/src/pages/account/Security.tsx` or its current name).
*   Every way an email credential on a verified domain of org O can leave an account deletes the
    account's links in O in the same transaction, unless the account is managed by O:
    `email_change.rs`, `CredentialStore::detach` (`credentials.rs` 147, used by detach routes),
    merge `move_to_user` (`credentials.rs` 194), and the console contact change.
*   Audit keys `Organization.Sso.LinkRemoved` and `Organization.Sso.LinksDeleted`, both mapped to
    `Security.Alert`. Phase B adds: removing a verified domain deletes the links of non-managed
    accounts on it.

#### A.18 Hosted page

`App.tsx` replaces the `/account` SSO landing (`SsoLanding.tsx`) with `/sign-in/sso`
(`SsoFinish.tsx`: handoff use, `flow_id`, "Continue as", error codes) and `/sign-in/sso-confirm`
(`SsoConfirm.tsx`: fixed menu); `/account` redirects to `/account/profile`. `UniversalLogin.tsx`
stores OAuth parameters and `flow_id`, calls `POST /sso/:slug/start`, sends `supports`, and handles
`status: "sso"` and `enroll_token`.

#### Audit keys added in phase A

`Organization.Sso.AccountLinked`, `.ProofFailed`, `.LinkProofsPaused`, `.OwnerBreakGlass`,
`.LinkRemoved`, `.LinksDeleted`, `.SessionWidened`, `.ReauthStepUp`: registered in the `key` module of `audit.rs`
and mapped to `HookEvent::SecurityAlert` in `webhook.rs`; the webhook catalogue test (~620-640)
is updated. Seat changes keep `Organization.Membership.Updated`.

### B. Org policies (design level)

**Phase readiness:** B gets a readiness addendum (route bodies, error codes, migrations) reviewed
before it starts. B depends on §A.9 (phone provenance), §A.12 (break-glass) and A15 (the legacy
`PUT` guard), all in phase A.

*   **Drafts and tests.** One versioned draft per org (`If-Match`), sealed under
    `sso_config_draft:<org_id>`. Configure and refresh routes write the draft, never live. Test
    sign-ins run resolve and decide with `Purpose::Test` against the draft or the live config and
    store a masked result tied to the version. Owners are exempt from the test budget, and
    authenticated test starts are exempt from A.15's org cap.
*   **Approval.** Every connection change except turning `sign_requests` on is approval-class, and so
    is **adding a domain**. Approval is by an owner (or platform admin) with a step-up minted only by
    an **anchored** passkey or TOTP: `complete_step_up` (`step_up.rs` 265) refuses other methods for
    approval purposes, since `health_step_up_proofs` has no method column; and these purposes are
    always required, even when `console_step_up_required` is false (today `spend_proof` is then a
    no-op). Pending approvals show as a banner in the console and the account org page, not only by
    email. Every owner is emailed with a field-by-field diff.
*   **Domains.** A newly verified domain does not govern (HRD, policy, JIT, SSO domain gate) until an
    owner approves it, and enforcement covers it only after the owner opts it in per domain
    (`domain_verifications.enforced`). Existing verified domains are backfilled as approved and
    enforced.
*   **IdP key change.** Detected when the approved draft's IdP key differs from the live one. Links
    under the old key stop matching. Carry-over is a separate owner action that copies links to the
    new key for subjects the owner confirms are the same IdP namespace; the dialog shows Owner,
    Admin, other and `migrated` counts.
*   **Policy route.** `PUT /organizations/:org_id/policy`, owner or platform admin only (they alone
    set `enforce_sso`, `allow_password_login`, `auto_provision_users`). Refused when: no live,
    approved connection tested in 30 days; `mfa_required` without `idp_mfa` seen in a test or the
    attestation; the caller has no live link and is not a platform admin; any owner is stranded (Terms;
    links ignored); a console admin's or
    platform-role holder's address is on the domain (warning and explicit confirmation). The legacy
    `PUT /organizations/:id` keeps A15's owner-only rule and stranded-owner guard; B5 adds the
    remaining checks to it and to the new route, with the console dialog in the same commit.
*   **Stranded owners (B5).** An owner (`owner_id` or Owner seat) with no break-glass credential for
    the org is stranded, whatever links they hold. Enforcement is refused while any owner is
    stranded; the dialog counts stranded owners and stranded staff.
*   **Domain removal** deletes the links of non-managed accounts whose email is on that domain, in
    the same transaction, with `Organization.Sso.LinksDeleted`.
*   **Session cap.** Stamped (`org_cap_at`, `org_idle_secs`) only on sessions with `sso_org_id` or
    `org_id` equal to the org, at every session-creation site (`/token`, refresh, phone, passkey
    login, email OTP, social, upstream, Health, `web_session`, `switch-org`), and clamped with one
    UPDATE on a policy change.
*   **Certificate notices.** A daily job in the existing background-task host (beside the retention
    runner) emails owners about IdP certificates, and about SP certificates once C1 exists.
*   **Actor-neutral cores.** Draft, test, submit and domain operations are written as functions taking
    an `Actor` (user, platform admin, setup link), so phase D reuses them.

### E. SCIM 2.0 (design level)

**Phase readiness:** E starts with the E0 spike, then a readiness addendum (full SQL, bodies),
reviewed before E1.

**E.1 Endpoints.** Base URL `https://<issuer>/scim/v2/<directory_id>`; the directory id is its own
UUID, not the org id. `ServiceProviderConfig`, `ResourceTypes`, `Schemas`; `Users` and `Groups` with
list, `POST`, and `GET`, `PUT`, `PATCH`, `DELETE` by id. `application/scim+json` (JSON accepted).
RFC 7644 §3.12 errors with `scimType`. Patch yes, bulk no, filter yes (max 200), sort no, etag no.

**E.2 Tokens and limits.** `Bearer tscim_<43 base64url>`, SHA-256 at rest, shown once, at most two
live per directory, no expiry, last use shown, revoked on the next request. Create and revoke need an
anchored step-up (owner) or a fresh portal code (IT contact). `/scim/v2/*` is outside the public IP
limiter: 600 a minute per token, 1,200 per directory. Failed authentication counts against a per-IP
limiter (20 a minute, then 10 minutes of `429`) before any database read, and unknown token hashes
are cached negatively for 5 minutes. `SCIM_ENABLED` (default false in production) gates the routes.

**E.3 What IdPs send.** Entra: `userName`/`externalId` `eq` and `and`, `excludedAttributes=members`,
PATCH with capitalised `op`, string booleans, path-less values with dotted keys, members added and
removed by filter or value list, `DELETE` after a hard delete. Okta: `userName eq`, `count=100`, PUT
for most updates and PATCH for activation, members by filter or replace, never `DELETE` of users.
Both expect `409` on duplicates. We support exactly this subset; other filters are `invalidFilter`.

**E.4 Storage.** Each resource is one JSON document as sent (attribute names normalised to schema
casing, values unchanged), with projected columns (`user_name`, `external_id`, `work_email`,
`active`, `display_name`) written in the same statement. Tables: `scim_directories` (org unique,
state, seat rule), `scim_tokens`, `scim_users` (SCIM id, `user_id`, `link_state` of `created`,
`linked`, `pending_link`, `unlinked`, `conflict`), `scim_groups`, `scim_group_members`,
`scim_recompute_queue`, `scim_request_errors`, `org_idp_group_roles`; columns
`organization_member_roles.granted_via`, `organization_members.role_granted_via` and
`suspended_source`, `users.managed_by_org_id`, `user_suspensions.source` and `org_id`.

**E.5 Directory users and accounts.** The match key is the normalised work email (`userName` when it
is an address, else the primary, else the `work` email) on a verified, approved domain. On create:
uniqueness (`409`); outside the org's domains, `unlinked` with no seat, for good; on a domain,
`find_accounts_by_email`: one verified match is `pending_link` (linked by the first SSO with proof),
unverified or several matches are `conflict`, none creates a managed account (`created`) with an
email credential. Phone numbers never link. SCIM never edits a linked account's credentials. A
linked directory user is never moved to another account.

**E.6 Directory authority, seats and roles.**

*   States: `observing` (records only; no seat changes, no SSO refusals, JIT as before);
    `authoritative` (after an owner runs the dry run and switches with an anchored step-up; setup
    links cannot); `paused` (SCIM answers `503` with `Retry-After`; nothing changes).
*   Creating a directory: `POST /organizations/:org_id/directory` (owner, anchored step-up); the
    portal calls the same core.
*   When authoritative: no `auto_provision_users`, no email-domain JIT, and SSO refuses people the
    directory does not know or has deactivated. The directory rule sits between §A.3 rules 3 and 4:
    linked directory users match by `scim_users.user_id`, unlinked ones by key.
*   `LinkWithoutProof`: the account's `managed_by_org_id` is this org, its directory user is
    `created`, and its email credential matches the SSO email, under any approved IdP key. Commit
    verifies the credential and `users.email_verified`, sets `scim_users.user_id` and `link_state =
    'linked'`, inserts `sso_links` (`linked_via = 'directory'`) and queues a recompute. A proof link
    of a `pending_link` user does the same.
*   **Exempt:** `owner_id` and Owner seats. Founder 2 Nov 2026: owners only, as Slack/Okta (the first
    design also exempted Admin seats with `role_granted_via = 'manual'`; no admin is exempt now). The
    directory never suspends, demotes or refuses them; when it deactivates one, owners are emailed.
*   Seat rule (Q2): `mapped_groups` (default) or `all`.
*   Role provenance: console, invitations, JIT and `DirectoryStore::put_seat` write `manual` rows
    only; `sync_idp_roles` writes `idp` rows only and refuses admin-scope template roles unless the
    owner made an Admin mapping. `mirror_legacy_role` and `sync_legacy_member_columns` carry
    `granted_via`. A sync that leaves no role suspends the seat under `mapped_groups`.
*   Mappings key on the SCIM group's `externalId` (else our group id), target the directory's own org
    only, and are made by owners with an anchored step-up.

**E.7 Deactivation.** In `authoritative` mode, on the request path, in one transaction (with
`_in` variants of `set_suspension` and `revoke_all_grants`): directory user inactive; seat
suspended (`suspended_source = 'directory'`) unless an admin suspended it; account suspended only
per Q1; sessions with `sso_org_id` or `org_id` of the org revoked. Admin wins: SCIM never lifts or
overwrites an admin suspension. Nothing is hard-deleted.

**E.8 Recompute worker.** Group changes store membership and queue one row per user. A worker,
spawned beside the `authz_outbox` worker in `main.rs`, claims 100 rows with `FOR UPDATE SKIP
LOCKED`, recomputes each user's seat and `idp` roles in its own transaction, writes the difference,
retries on the hooks v2 schedule, and marks `failed` after the last retry (alert, console count).
Targets: deactivation to OpenFGA 2 minutes p95; group-driven seat loss 5 minutes p95. Metrics:
request counts, queue depth, lag, deprovision time. Errors table kept 30 days.

**E.9 Parsing.** E0 spike: `scim_v2 1.0.0` AST for `emails[type eq "work"].value`, `members[value eq
"x"]`, path-less dotted keys and `and`; MSRV 1.88; `cargo audit`. Fallback: our own `ScimFilter`,
`PatchPath`, `PatchOp`, `ListResponse`, `ScimError` in `crates/api/src/scim/types.rs` with a
subset parser.

**E.10 Events, erasure, retention.** `Directory.*` keys are unmapped hooks except seat changes
(`Organization.Membership.Updated`). `record_event_in(tx, event)` is added beside `record_event` in
`handlers/consents.rs` over an `AuditStore::insert_in`. `scim_users` joins `ERASURE_EXTRA_TABLES`
(erasure empties `resource` and nulls `user_id`). Retention classes `scim_deleted_resources` and
`scim_request_errors` (30 days) carry a `legal_basis`.

**E.11 Directory view.** Read-only, for owners, admins and platform admins: users with masked email
and phone, active, link state, groups; groups with counts and mappings.

### D. Setup links (design level)

**Phase readiness:** D starts with a readiness addendum holding the M-D SQL.

*   **Link:** `tsl_` plus 43 base64url characters, SHA-256 at rest, at
    `https://<issuer>/org-setup#t=...` (SPA page `/org-setup`, API `/setup/*`). Bound to one contact
    email. Intents `domain`, `sso`, `scim`. 1 to 30 days, default 7. One active per org (partial
    unique index); issue revokes the previous one in the same transaction and emails after commit.
    Issued and revoked by owners and platform admins (Q4) with an anchored step-up.
*   **Opening:** a `setup_link` email code (§A.10), 5 attempts per code; 10 wrong codes lock the link
    for an hour and email the issuer; `failed_codes` resets when a code verifies; a concurrency test
    covers two simultaneous verifies. Portal session cookie `__Host-treato_setup` (30 minutes idle,
    8 hours absolute), or `treato_setup` without the prefix when the issuer is plain
    `http://localhost`, as `bind_cookie` drops `Secure` on http. The console's same-origin table
    applies.
*   **What it can do,** through B's actor-neutral cores: add domains (pending approval), write and
    test drafts, submit for approval, create the directory and SCIM tokens (fresh code), see counts
    and the last 20 SCIM errors. It cannot approve anything, carry links over, make the directory
    authoritative, map groups, change policy, or see members or directory users.
*   **Audit:** actor `{type: "setup_link", id}`; `AuditActor.name` is never an email.

### C. Signed AuthnRequests (design level)

**Phase readiness:** C gets a readiness addendum with the M-E SQL.

*   One sealed SP key per org in `saml_sp_keys`, created lazily on the first SAML save or metadata
    request (`INSERT ... ON CONFLICT DO NOTHING`, then read), in `spawn_blocking`.
*   `SamlSp::from_config(cfg, base_url, slug, sp_key: Option<&PKey<Private>>)`.
*   `IdpMetadata` gains `want_authn_requests_signed` from the IdP's `IDPSSODescriptor`.
*   Signing uses samael's `signed_redirect`; `login_hint` is appended after. No public route calls
    samael's `UrlVerifier`. The failing-first test verifies the redirect signature in process with
    `openssl` and the SP certificate; Keycloak is a second check.

--------------------------------------------------------------------------------

### Data model changes (phase A, in commit order)

The last migration at `433ed74` is `062_invitation_invitee_user.sql`; numbers are taken at commit
time. Each file has a manual rollback note, as the existing ones do.

| Commit | Migration | Contents |
|---|---|---|
| A3 | `<n>_users_email_lower.sql` | `CREATE INDEX idx_users_email_lower ON users (lower(email))` |
| A4 | `<n>_sso_assurance.sql` | `authorization_codes`: `amr TEXT[] NOT NULL DEFAULT '{}'`, `acr TEXT`, `auth_time TIMESTAMPTZ`, `sso_org_id UUID`; `sessions`: `sso_org_id UUID`, `org_cap_at TIMESTAMPTZ`, `org_idle_secs INT`, partial index on `(sso_org_id, user_id)`. The 060 columns `auth_amr`, `auth_acr`, `auth_time` are reused, not duplicated |
| A6 | `<n>_sso_links.sql` | `sso_links` (§A.4, org and user `ON DELETE CASCADE`, `name_id_format TEXT`, `linked_via` in `proof`, `email_code`, `provisioned`, `directory`, `migrated`, `carried`); `users.managed_by_org_id UUID REFERENCES organizations(id) ON DELETE SET NULL`; the copy of today's links for non-privileged accounts |
| A8 | `<n>_sso_handoffs.sql` | `sso_handoffs (handoff_hash TEXT PRIMARY KEY, browser_hash TEXT NOT NULL, session_id UUID NOT NULL REFERENCES sessions(id) ON DELETE CASCADE, initiated TEXT NOT NULL CHECK (initiated IN ('sp','idp')), flow_id TEXT, expires_at TIMESTAMPTZ NOT NULL)`; `sso_login_states.flow_id TEXT CHECK (char_length(flow_id) <= 64)`; the deploy-step revocation of old SSO sessions (§A.1); rollback note: revoke `sso_org_id IS NOT NULL` sessions first |
| A11 | `<n>_factor_provenance.sql` | `passkeys`: `enrolled_amr TEXT[]`, `enrolled_sso_org_id UUID`, `enrolled_via_factor TEXT`, `enrolled_via_enrol_token BOOLEAN NOT NULL DEFAULT FALSE`; `users`: `totp_enrolled_at`, `totp_enrolled_amr`, `totp_enrolled_sso_org_id`, `totp_enrolled_via_factor`, `totp_enrolled_via_enrol_token`; `user_credentials`: `attached_amr TEXT[]`, `attached_sso_org_id UUID`, `attached_proof TEXT NULL CHECK (attached_proof IN ('sms_signup','password','phone','email','none','legacy'))` (default NULL; `UPDATE ... SET attached_proof = 'legacy' WHERE credential_type = 'phone'` for rows existing at migration; NULL never anchors); `sessions.auth_factor_ref TEXT`; `organizations.enterprise_started_at TIMESTAMPTZ`, backfilled to `created_at` where `sso_config IS NOT NULL` |
| A13 | `<n>_sso_link_pending.sql` | `sso_link_pending` (§A.11): `id_hash TEXT PRIMARY KEY`, `browser_hash`, `organization_id` (CASCADE), `user_id` (CASCADE), `idp_key`, `subject`, `name_id_format`, `amr TEXT[]`, `initiated`, `flow_id`, `identity JSONB` (name and groups only), `otp_request_id UUID`, `created_at`, `attempts INT`, `expires_at` |
| A13a | `<n>_step_up_reauth.sql` | `sso_login_states.reauth_session_id UUID`, `reauth_purpose TEXT`; step-up proof rows gain `sso_org_id UUID` (method is added in A13) |

`OrganizationSettings` gets `#[serde(default)]` on the struct in A4, so rows written by older builds
read with defaults when phase B adds fields.

### Routes (phase A)

All new routes answer errors with `ApiError::coded`.

| Route | Request | Response |
|---|---|---|
| `POST /identify` | adds `supports` | adds `status: "sso"`, `sso: {org_slug, org_name, required}` |
| `POST /sso/:org_slug/start` (new) | `{flow_id, login_hint}` | `200 {redirect}` + bind cookie; `503 sso_unavailable` (gate) or `sso_busy` |
| `GET /sso/:org_slug/login` | `flow_id` | `303` to the IdP, or `303 /sign-in/sso#e=` |
| `POST /sso/saml/:org_slug/acs`, `GET /sso/oidc/:org_slug/callback` | as today | `303` to `/sign-in/sso#h=`, `/sign-in/sso-confirm#p=` or `/sign-in/sso#e=` |
| `POST /sso/handoff` | `{handoff, use}` | §A.1 step 4 |
| `POST /sso/link/passkey-options` | `{pending}` | `200 {publicKey}` |
| `POST /sso/link/email-code` | `{pending}` | `202 {"sent": true}` always |
| `POST /sso/link/verify` | `{pending, method, proof}` | `200 {handoff}`; `400 invalid_proof`; `410 proof_pending_expired`; `429 proof_attempts_exceeded`; `503 sso_link_paused` |
| `GET /organizations/:org_id/sso/link-status` | | `200 {paused_until, accounts_over_monthly_limit}` (owners, admins) |
| `POST /account/sso-links/allow` | step-up `sso_link_allow`, unbound session | `204` (lifts the 30-day stop) |
| `GET /account/sso-links`, `DELETE /account/sso-links/:org_id` | step-up `sso_link_remove` on delete | `200 {links}`, `204` |
| `POST /switch-org` | optional `X-Treato-Step-Up` (`sso_session_widen`) | `403 sso_session_org_bound` |
| `POST /sso/reauth/start` (A13a) | `{purpose, return_to}` | `200 {redirect}`; `403 sso_session_org_bound` for person-scoped purposes |
| `POST /account/step-up/reauth/claim` (A13a) | `{claim}` | `200 {proof}`; `400 invalid_claim`; `idp_reauth_not_fresh` is shown on the return page |
| `POST /oauth/authorize`, `/token`, `POST /refresh` | unchanged | codes and tokens carry assurance and binding; `403 sso_not_for_health` |

New account step-up purposes (closed list `valid_step_up_purpose`, `mobile_auth.rs` 128-160):
`sso_link_remove`, `sso_link_allow`, `sso_session_widen` (anchored passkey or TOTP only, through
`spend_account_proof`).

### Security analysis and threat cases

| # | Threat | Control | Residual |
|---|---|---|---|
| T1 | Login CSRF, code interception, stale-tab code | `/oauth/authorize` with app `state`, PKCE, `nonce`; handoff bound to browser, single use; `flow_id`; IdP-initiated never mints app codes | a client that ignores `state` |
| T2 | Hostile IdP or setup link changes the connection or adds a domain | approval-class changes and domains; owner approval only with an anchored factor; banner and diff | an owner approving a hostile change |
| T3 | Hostile IdP takes an existing account | links bound to the IdP key; first link needs an anchored passkey or TOTP; email code only for non-privileged accounts without either | the email-code residual (A.11) |
| T4 | Someone with a session (or the mailbox) adds a factor or a phone, then proves or approves with it | factor-enrolment step-up (entry); bound sessions cannot enrol or attach (§A.5); anchoring refuses factors enrolled in SSO, email-code, magic-link or federated sessions, and a phone anchors only if verified before enterprise start or attached in an anchored session with a non-email proof (§A.9) | a factor enrolled before enterprise start by someone who already held the account |
| T5 | IdP admin, as a linked doctor, acts in another org, in Health, through another minter or route, or as platform staff; or the hospital mailbox reaches Health by email code | §A.5: one claim builder takes the session; every minter carries the binding or refuses; deny-by-default allow-list in `finish_authenticated`; routes outside `auth_middleware` read the binding; `console_power` false whatever the flag; Health refuses bound sessions and email-code sign-in on SSO domains (§A.8) | backendgo data paths that ignore the token: covered by the launch gate (`ENTERPRISE_SSO_ENABLED` off in production until backendgo confirms, Q7) |
| T6 | Hostile IdP locks accounts through proof failures | separate link-proof counter; sign-in lockout untouched; per-org pause with owner banner | the org's own link proofs pause for an hour |
| T7 | IdP admin or org admin locks the owner out via enforce SSO | break-glass for `owner_id` and Owner seats (anchored passkey, or password plus anchored TOTP); A15 makes the enforce fields owner-only and refuses while any owner is stranded, links ignored | an owner who loses every break-glass credential after enforcement |
| T7a | A reassigned NameID inherits a former employee's link | `name_id_format` stored; email or unspecified formats also need the asserted email to equal a verified email of the account, else proof; missing id attribute refuses | an IdP that reuses a persistent identifier |
| T7b | Slow TOTP guessing over months | 20 failures per account per 30 days, then the holder must re-allow from an unbound session | about 0.02 % per year |
| T7c | Links created by the old, unproven code | migrated only for non-privileged accounts; existing SSO orgs' enterprise start = `created_at` | non-privileged accounts linked before this change keep their link |
| T8 | Links outlive employment | holder removes links; email change on the org domain deletes them; directory deactivation (E) | none |
| T9 | Duplicate or wrong account by legacy email | lookup over credentials and `users.email`; ambiguity refuses | old duplicates are refused, not merged |
| T10 | IdP MFA used for console or other orgs | `sso`, `idp_mfa` have no factor class; `require_org_mfa` checks `sso_org_id` | none |
| T11 | Rate-limit exhaustion | per-org cap counts anonymous starts only (B exempts tests); per-IP limits | distributed attacker slows anonymous starts |
| T12 | Alerts warn the attacker | email only to non-org addresses; push via backendgo (D12) | until D12, accounts with only an org address get no alert |
| T13 | HRD account oracle | domain-only answer, same for all addresses; phones not routed | reveals that a domain uses Treato |

--------------------------------------------------------------------------------

## Alternatives Considered

### A: Keep SSO minting codes, and add `state`, PKCE and `nonce` columns (revision 1)

*   **Pros**: fewer moving parts in the web app.
*   **Cons**: a second code-minting path that skips consent, `first_party` and the Health step-up,
    and must be kept in step with `authorize_with_token` forever.
*   **Reason for Rejection**: one path to codes.

### B: Buy WorkOS

*   **Pros**: mature Admin Portal and Directory Sync.
*   **Cons**: a second identity system; staff data with a US processor; breaks the one-writer seat
    rule; the founder's rule is parity in Treato ID.
*   **Reason for Rejection**: splits identity.

### C: `scim-server` 0.5.3 as the SCIM layer

*   **Pros**: request handling, storage trait, tenancy.
*   **Cons**: its own resource model and storage trait, outside our transaction; last updated on
    crates.io 21 Sep 2025.
*   **Reason for Rejection**: seats must change in the same transaction as the directory.

### D: Stateless signed setup link

*   **Reason for Rejection**: single-active, revocation and attempt counting need a row.

### E: Setup link without an email code (WorkOS dashboard style)

*   **Reason for Rejection**: hospital emails get forwarded; one code is cheap.

### F: IT contact as a Treato ID member with an "IT admin" role

*   **Reason for Rejection**: accounts and tuples for outsiders that outlive the setup.

### G: SCIM deactivation suspends the account every time

*   **Reason for Rejection**: a Treato ID is also a patient account (Q1).

### H: SSO claims and SCIM groups both set roles

*   **Reason for Rejection**: two writers; Entra sends ids in claims and names in SCIM; roles flap.

### I: Link outside-domain directory users at their first SSO sign-in (revision 1)

*   **Reason for Rejection**: the hospital controls both SCIM and the IdP, so "their own sign-in"
    is the hospital's assertion (review Blocker 2).

### J: Decrypt AES-256 assertions ourselves, or pin samael PR #90

*   **Reason for Rejection**: hand-written XML Encryption breaks the founder's library rule; an
    unmerged fork is unreviewed crypto. Wait for a samael release.

### L: A phone code as a first-link proof (revision 3)

*   **Pros**: covers staff who sign in by phone and have no passkey or TOTP.
*   **Cons**: a new reason to send SMS; phone numbers on hospital records may be shared or
    reassigned.
*   **Reason for Rejection**: founder decision of 29 Oct 2026. Stranded staff use the enrolment-only
    token after an existing phone-code sign-in instead (§A.13).

### K: `scim-filter` 0.2.3 for parsing

*   **Reason for Rejection**: last release January 2024; `scim_v2` has a parser, and the fallback is
    our own subset parser.

--------------------------------------------------------------------------------

## Library choices

| Piece | Recommendation | Version, licence, activity (crates.io, 29 Oct 2026) | Gap and what we write |
|---|---|---|---|
| SAML SP | **`samael`** (keep) | 0.0.22 (7 Jul 2026), MIT, releases Mar, Jun, Jul 2026, about 251,000 downloads in 90 days | Signed AuthnRequest: `signed_redirect` (RSA-SHA256, ECDSA-SHA256). Not used: `UrlVerifier` on public routes (panics); decryption (AES-128 only; PR #90 for AES-256 open since 29 Apr 2026); SLO (message types only). We write the `AuthnContextClassRef` extraction |
| SP key and certificate | **`openssl`** 0.10 (keep) | in tree; samael takes its `PKey` | none |
| Upstream OIDC | **`openidconnect`** 4.0.1 (keep) | in tree | `login_hint` through the typed `set_login_hint` |
| SCIM types and parser | **`scim_v2`** 1.0.0 | MIT, 20 Sep 2026, about 92,000 downloads in 90 days | spike first (E.9); we write `filter_sql.rs`, `patch.rs`, handlers; fallback subset parser |
| SCIM framework | none adequate | `scim-server` (Alternative C), `scim_proto` (Kanidm-internal), `cream` 0.2.2 (small) | handlers, about 1,500 lines with tests |
| Rate limits, tokens, hashing, DNS, IDNA | existing `ratelimit.rs`, `rand`, `sha2`, `subtle`, `hickory-resolver`, `idna` | in tree | none |

## Non-Functional Requirements

*   **Security and privacy.** The threat table. Every new admin write has step-up and an audit event
    with request context; approval purposes need an anchored factor. Secrets are hashed or sealed and
    never returned. Alerts never go to the hospital mailbox.
*   **Performance.** `/identify` adds two indexed reads. Anchoring walks at most 8 factor links.
    SCIM group changes recompute in the background.
*   **Rollout.** Phase A changes behaviour only for SSO users and for code-exchange tokens (they gain
    `amr`). The web bundle and server ship together (the bundle is served from `static/`), so the
    handoff page and server change land in one deploy. `SCIM_ENABLED` gates phase E. Nothing is
    pushed before parity.
*   **Rollback.** Before redeploying the previous build, revoke every SSO-bound session
    (`UPDATE sessions SET is_revoked = TRUE WHERE sso_org_id IS NOT NULL AND NOT is_revoked`): the
    old build ignores the column and would give those sessions full claims. Then redeploy; new tables
    and columns are ignored; migrations are additive. The A8 migration's rollback note says the
    same.
*   **Compatibility.** No endpoint the ten client apps call changes shape. `/identify` changes only
    for callers that send `supports`. Errors keep their shape except on new routes (§A.0).

--------------------------------------------------------------------------------

### Additional Resources

*   `docs/PARITY_PLAN.md`; `docs/designs/identity-authorization-program.md` §7.2 to §7.5, D2, D5,
    D11, D12; `docs/designs/console-access.md` §2 to §5; `docs/LOGTO_GAP.md` §2.14, §3.
*   `/Volumes/Seagate/Code/treato/.egm/enterprise-sso-scim/reviews.md` (three rounds).
*   Microsoft Entra SCIM endpoint tutorial (updated 15 Sep 2026); Entra SAML token encryption;
    Okta SCIM 2.0 guide; WorkOS Admin Portal guide and `generate_link` reference.
*   RFC 7643, 7644, 7636, 8176, 9207; OpenID Connect Core; SAML 2.0 Bindings §3.4.4.1.
*   samael 0.0.22 source; samael PR #90.

### Future Improvements

*   SAML single logout, after `end_session` (Wave 5) and a non-panicking redirect-signature check.
*   Encrypted assertions, once samael decrypts AES-256. SP key rotation.
*   Department mappings. Google Workspace directory sync (Q6). The audit-log stream (Wave 4).
*   A credential backfill so `users.email` is never the only record of an address.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

One task per commit, in this order. Each commit passes the repo gates (`repo-workflow`), adds a test
that fails before it (except A0 and A1, which add test tooling), runs `security-review` for
handler, middleware, auth or storage changes, and loads `auth-ui` for `web/`. DB tests run only on
`treato_test_*` databases with `TREATO_REQUIRE_DB=1`. Line numbers are re-checked at each commit.
Nothing is pushed.

**Entry:** the entry criteria in the header.

### Phase A (commit level)

**Readiness rule:** before each commit, the implementer re-greps its call sites, constructors,
JSON-asserting tests and pinned-column tests at the current `main`, and adds anything missing to
the commit. The checklist column below is what the Round 4 readiness review named; it is a floor.

| # | Commit | Test that fails first | Readiness checklist (also touch, rewrite or add) |
|---|---|---|---|
| A0 | DB-gated tests fail without a database when `TREATO_REQUIRE_DB=1` | none (tooling); a unit test of the pure `db_gate(url, require) -> Gate` | a pure function, no environment mutation; the 27 storage test files that define `test_url()` call one shared helper in `crates/storage/tests/support/mod.rs` (there is no `tests/common/mod.rs` today); `.github/workflows/ci.yml` (~90-92) sets `TREATO_REQUIRE_DB=1` where a database runs; the local gate in `repo-workflow` lists it |
| A1 | Vitest for `web/src/lib`, passing tests only | none (tooling) | `web/package.json` and `package-lock.json`; a Vitest version pinned to one that supports the repo's Vite 6; `web/vitest.config.ts`; `npm test` in CI and in the `repo-workflow` gate list |
| A2 | Coded errors; callback refusals as `303 #e=`; unknown slug `303`; `public_sso_code` table | a refused OIDC callback through `test_support::Stub` answers `303 /sign-in/sso#e=sso_domain_not_allowed` | `crates/api/src/error.rs`; `sso.rs` (`reject`, `sso_login`), `sso_saml.rs` (~782-1007), `sso_oidc.rs` (~684-842); rewrite JSON-asserting tests in `sso_oidc_tests.rs` (1179, 1200, 1229, 1380, 1483 and others), `sso_saml_tests.rs`, `sso_domain_tests.rs`; `web/src/lib/{api-helpers.ts,ssoErrors.ts}` |
| A3 | `_in` store variants; `find_accounts_by_email`; `users(lower(email))` index | an account known only by legacy `users.email` and one with an email credential both come back, with `via_*` flags and status | `crates/storage/src/{sessions,users,credentials,organizations,codes}.rs`; `AccountMatch` in `credentials.rs`; `status <> 'deleted'` (there is no `deleted_at`) |
| A4 | Session assurance from the 060 columns; code assurance; `/token`, refresh grant and `POST /refresh` carry `amr`; ID token `amr`, `acr`, `auth_time`; discovery; `sessions.sso_org_id` | password plus TOTP gives `["password","totp","mfa"]` through code, both refresh routes and the ID token | `crates/common/src/{oauth,oidc,session,organization}.rs` (`#[serde(default)]`); `sessions.rs` (`SESSION_COLUMNS` 44-58, `BrowserAssurance` 47, 790-797, 816-819); `codes.rs` explicit columns; pinned-column tests `sessions_queries.rs` (118-149); `refresh.rs` (156-180); every `AuthorizationCode` literal (`authorize.rs` 409, 484, 786, 861; `social.rs` 1205; `health_otp.rs` 419); commit message lists `acr`/`auth_time` readers checked |
| A5 | Split `sign_in` (interim shape; today's lookups, session and code); `email_domain` uses `normalize_domain` | unit tests of `decide` for today's refusals: inactive account, suspended seat, no seat with auto-provision off, JIT seat with it on | `sso.rs` (`sign_in`, `process_sso_login` 1442, `process_linked_sso_login` 1572), `sso_saml.rs`, `sso_oidc.rs`, new `sso_flow.rs`, `org_sign_in.rs` (`email_domain` 109); `the_email_is_required_and_a_suspended_member_is_refused` (`sso_oidc_tests.rs` 1992-2045) stays green |
| A6 | `sso_links` (CASCADE), `managed_by_org_id`, NameID format rule, missing id attribute refuses, copy for non-privileged accounts, `NeedsProof` (refuses until A13), erasure list | a migrated link of a privileged account is not copied; a link with an `emailAddress` NameID and a different asserted email does not match; a missing mapped id attribute refuses | new `crates/storage/src/sso_links.rs`; `sso_saml.rs` (~724 fallback removed); `erasure.rs` (`ERASED_TABLES`); rewrite tests that seed `member.sso_identity` (`sso_oidc_tests.rs` 1944-1958, 2028-2041; `sso_saml_tests.rs` ~1278); upgrade test with SAML, OIDC, old-issuer and privileged rows |
| A7 | Binding enforcement (§A.5): claims wrapper, minters, declared route-policy table and deny-by-default check in `finish_authenticated`, bound views, people limits, outside-middleware sites, cookie-path binding | one test per row of the §A.5 tables (minters, refused-by-name handlers, outside-middleware sites), one test of a `Refuse` route (`GET /security-score`), the route-policy equality test, each with a bearer and a bound cookie session; bound sessions created by setting `sso_org_id` directly | entry: the server agent's owner-by-invitation and co-owner fixes are on `main`; new `crates/api/src/route_policy.rs` (table, `ProtectedRoutes` builder, boot check) and `crates/api/src/sso_binding.rs` (check, `people_limits`); `routes.rs` (protected routes through the builder); `web_session.rs` (`resolve_browser_session` 227-291 returns `sso_org_id`; `BrowserAuth`) and `admin_middleware` (~406); bound views in `profile.rs` (62-147), `security.rs` (146-248), `account.rs` (links), `sso.rs` `list_user_organizations`, `consents.rs` (298-300 terms only); people limits in `organizations.rs` (`plan_invitations` 753-766, resend ~930-951, `set_member_roles` 655-710) and `sso.rs` (`add_member` ~976, `update_member_role` 1232, `remove_member` 1289-1341); `require_user_subject` returning `(User, SessionBinding)` with callers `authorize.rs` 320, `device.rs` 624 and 700, `social.rs` 825, `upstream.rs` 287, and `impersonate.rs` 843 moved to `require_user_subject_without_session`; `middleware.rs` (`finish_authenticated` ~282); `handlers/mod.rs` (`require_user_subject` ~318) and its callers `social.rs` (~819, 1408), `upstream.rs` (629); `device.rs` (622-730); `sso.rs` handlers named in §A.5 (317, 406, 501, 976, 1232, 1289); `org_admin.rs` (305, 355); `credentials.rs` (79-190); `claims.rs` (wrapper; old builders private); every caller (`token.rs`, `refresh.rs`, `token_exchange.rs`, `device.rs`, `switch_org.rs`, `login.rs`, `email_otp.rs`, `otp.rs`, `phone.rs`, `passkey_login.rs`, `profile.rs`, `register_email.rs`, `social.rs`, tests); `middleware.rs` (binding extension, task-local); `organizations.rs` guards (104-162); `sso.rs` guards and `list_user_organizations`; the account-security handlers; `console_guard.rs` (`console_power` 114, `admin_middleware`), tested with `ADMIN_MFA_REQUIRED=false`; `web_session.rs`; `authorize.rs` (305, 634, 852) |
| A8 | Handoff; `POST /sso/:slug/start`; resume `/oauth/authorize`; refresh rotation at consume; launch gate; hosted SSO tokens; `idp_mfa`; remove `complete_sso_login` and `HOSTED_SSO_CLIENT_ID`; deploy-step revocation of old SSO sessions | through `Stub`, a public client finishes SSO with PKCE, `state`, `nonce`; concurrent consumes; `use = "authorize"` returns no refresh token; gate off answers `sso_unavailable`; the upgrade test shows a `treato-sso` session and a session of a user with `last_sso_login` revoked by the migration, and another user's session untouched | new `crates/storage/src/sso_handoffs.rs` (`SsoHandoffStore`) and its re-export (`crates/common/src/lib.rs` ~60 if types live there); `SsoLoginState` save and consume with `flow_id` and the `sso_states.rs` tests; `upstream_oidc.rs` 832 (`login_hint`); `web_session_tests.rs` (~584, `treato-sso` cases); `session.rs` (112-133); `config.rs` (`ENTERPRISE_SSO_ENABLED`); `mfa_policy.rs` (`require_org_mfa` 352); tests that expect `?code=` from a callback; the migration's rollback note (revoke `sso_org_id IS NOT NULL` sessions before redeploying the old build) |
| A9 | IdP-initiated through the handoff; "Continue as" data; "Open <app>" link | an unsolicited response creates no `authorization_codes` row; the handoff body has `account` and `replaces_other_account` | `sso_saml.rs` (`start_mode` ~913); `sso_handoff.rs`; account page link component |
| A10 | Health refuses SSO (session-based); Health email-code sign-in refused on SSO domains | Health with a bound hosted session is `403 sso_not_for_health`; a Health code with `sso_org_id` is refused; a Health email-code send to an address on a verified domain of an org with a live connection answers `403 health_use_phone` and mails nothing, and verify refuses too | `authorize.rs` (305-348), `token.rs` (`exchange_health_code` 1137), `health_otp.rs` (~400 send, 612-642 verify), `org_sign_in.rs` (`governing_org_for_domain`) |
| A11 | Factor and phone provenance; anchoring; enterprise start; `passkey_login` refuses bound-enrolled passkeys; `health_otp` email-channel `amr` | table test of every anchoring rule, including a phone attached with an email proof, a phone added by `add_credential` (`none`), and a NULL row (none anchor); a phone added unverified and then verified by a code sign-in keeps `attached_proof = 'none'` | `passkey.rs` (223), `health_passkey.rs` (211-216), `totp.rs`, `passkey_login.rs` (541-618), `login.rs` (TOTP path), `otp.rs`, `phone.rs` (~460), `phone_attach.rs`, console contact change, `health_otp.rs` (~410, 620-633), `handlers/credentials.rs` (`add_credential` 79-190), the verify-on-sign-in sites `otp.rs` (512-515) and `email_otp.rs` (120-125, 313-315), which must not touch `attached_*`; migration sets `legacy` only on existing phone rows, column default NULL; `NewPasskey` literals (`admin_users_tests.rs` 825, `console_guard.rs` 533); pinned columns `users_queries.rs` (30), `sessions_queries.rs`; `_sqlx_migrations.installed_on` read at startup |
| A12 | Email codes have a purpose | a `sso_link` code fails at `/email/otp/verify` | `crates/auth/src/email_otp.rs`; the five callers of §A.10; `EmailService` `send_code` if needed |
| A13 | First-link proof; limits (incl. 30-day cap); pause and link-status route; `spend_account_proof`; method and anchoring in `complete_step_up`; widening; alerts and payload; audit keys | an owner cannot link by email code or password; an anchored passkey with UV links; 10 failures lock link proofs but not `/login`; 20 in 30 days stop proofs until allowed; concurrent verifies of one pending link | new `handlers/sso_link.rs` and `crates/storage/src/sso_link_pending.rs`; `routes.rs`; `ratelimit.rs`; `step_up.rs` (265-319); `sessions.rs` (`clear_sso_binding_in`); `webhook.rs` (`SecurityAlert`, catalogue test ~620-640); `audit.rs` keys; `mobile_auth.rs` purposes; `EmailService` templates; console banner and people-page count |
| A13a | Org-scoped step-ups for bound sessions; IdP re-authentication (`ForceAuthn`, `prompt=login` with `max_age`); proof `sso_org_id`; consume returns it | a bound session gets an `emergency_access` proof by IdP re-auth and its row has `sso_org_id = O`; an old `AuthnInstant` or missing `auth_time` is `idp_reauth_not_fresh`; another subject is refused; `password_change` stays refused; IdP re-auth cannot mint `sso_session_widen` | `sso_saml.rs` (start, ACS purpose `reauth`), `crates/auth/src/saml.rs` (`force_authn`, `authn_instant` on `VerifiedSamlIdentity`), `upstream_oidc.rs` (832: `prompt`, `max_age`, `auth_time` check), `sso_oidc.rs` (callback purpose), `step_up.rs` (proof `sso_org_id`, method `idp_reauth`, claim route), `handlers/step_up.rs` `consume_step_up` (returns `sso_org_id`), `route_policy.rs`, `audit.rs` and `webhook.rs` (`Organization.Sso.ReauthStepUp`), `SsoLoginState` save and consume; Keycloak check of `ForceAuthn` as a second test |
| A14 | Enrolment-only token | a governed phone-code sign-in with an anchoring phone returns `enroll_token`; with a non-anchoring phone it does not; the token is refused elsewhere and spent once under concurrency | `mfa_policy.rs` (257-283, new resolver, `EnrolmentScope`), `middleware.rs` (~239-267), `phone.rs` (~460), `otp.rs`, enrolment handlers (`Option<Extension<Claims>>`), `org_sign_in.rs`; `temp_data` storage |
| A15 | Legacy `PUT` guard: owner-only enforce fields, stranded-owner refusal, `default_role` guard | an org admin cannot set `enforce_sso`; enforcement with a stranded owner is `409 owner_stranded` | `sso.rs` (`update_organization` 315-400); console dialog in `web/src/pages/dashboard/Organizations.tsx` |
| A16 | Passkeys and LDAP obey enforce SSO; passkeys allowed with password fallback; break-glass | a governed passkey sign-in is `403 sso_required`; `owner_id` without a seat signs in with password plus anchored TOTP, audited and emailed | `org_sign_in.rs` (`SignInMethod`, `decide` 119-152), `passkey_login.rs`, `ldap.rs`/`login.rs` (`login_ldap`), `audit.rs`, `webhook.rs` |
| A17 | `/identify` HRD | identical bodies for existing and unknown addresses with `supports`; unchanged without it | `identify.rs`, `org_sign_in.rs` |
| A18 | SSO rate-limit tier, per-org anonymous cap, pending cap | 50 starts a minute from one IP pass; over 20,000 pending answers `sso_busy` and increments the metric | `ratelimit.rs` (`AdminRateLimiter::named`), `routes.rs`, `sso.rs`, `metrics.rs` |
| A19 | Link list and removal; every email-removal path deletes org links | removing an org-domain email by change, detach or merge deletes the links, except for a managed account | `account.rs`, `email_change.rs`, `credentials.rs` (`detach` 147, `move_to_user` 194), merge handler, console contact change, `routes.rs`, the account Security page, audit keys |
| A20 | Hosted page | a Vitest of the parameter round trip and `ssoLoginUrl` fails on today's code | `web/src/App.tsx`, `UniversalLogin.tsx`, new `SsoFinish.tsx`, `SsoConfirm.tsx` (replacing `SsoLanding.tsx`), `web/src/lib/{oauth,api-helpers}.ts` |

**Carried from A7 (built 29–30 Oct as A7a `d617dae`, A7b `09c569e`, A7c `1f09594`).**
- The step-up routes are `Refuse` for bound sessions until A13a. Before A13a a proof row has no `sso_org_id`, so a bound session's `emergency_access` or billing proof would read as the person's own. A13a flips them to `AllowBoundView`.
- A10 adds the Health refusal in `authorize_with_token` and `exchange_health_code`, and A11 adds the `passkey_login` check of `enrolled_sso_org_id`; the code and column they need arrive in those commits.
- The bound view of `/account/sso-links` comes with A19, and `/sso/reauth/start` and the reauth claim route come with A13a.
- `PUT /profile` and `GET /organization-scopes` are not in §A.5 and are `Refuse` by default. Revisit them with phase B's org admin pages.
- **Carried from A8 (`1df8e9d`):** `ENTERPRISE_SSO_ENABLED` defaults to off, because Health refuses bound sessions only from A10 and the hosted `/sign-in/sso` page arrives in A20. The founder's rule (27 Oct) is no on/off switches before launch. This gate is not a feature switch, though: it is the Q7/D12 launch condition, so it goes only when backendgo (on its `main`, checked 30 Oct) does three things. It refuses a token whose `treato.sso_org` names another org. It authorizes org actions from the token's tenants. It refuses an org-scoped step-up proof whose `sso_org_id` is another org; today `authidentity.StepUpConsumer` accepts any 2xx and ignores the body. Plan: build that backendgo work with W7 app adoption, then remove the gate rather than leave a switch.
- An org with `is_mfa_required` refuses SSO unless the IdP asserts MFA. Entra v2 omits that by default, so phase B's connection setup must say how to send it.
- **Built 30 Oct as A10 `f2e6176`, A11 `1f59797`, A12 `f9bfac2`.** What they chose or left for later commits:
  - `health_use_phone` answers in Health's own error shape (`{"error":{"code","message"}}`), not `ApiError::coded`'s, because the Health app parses that shape. Resend is refused as well as send and verify. "Live connection" is `sso_config` present on an active org until phase B adds drafts.
  - A11 adds `user_credentials.attached_via_factor` (not in the column list above): a phone attached with proof `phone` anchors only if the attaching session's factor does, so a phone attached by email cannot launder a second one. `*_via_enrol_token` is false until A14, which must set it for the §A.13 token only (the existing forced-enrolment token follows a password or email-code sign-in and proves nothing). `email` (Health's old email-code `amr`) counts as tainted next to `email_otp`.
  - `handlers/factor_anchor.rs` (`is_anchored`, `load_user_factors`, `anchor_context`, `is_anchored_for_org`) has `dead_code` allows that A13 removes when it reads them. The migration time is read by query, not once at startup.
  - A legacy `users.phone` that gets its credential row at sign-in has no recorded proof (NULL, never anchors). Health code-exchange sessions carry no `auth_factor_ref` (the code has no column for it), so a passkey enrolled in Health after an enterprise start anchors only by rule 2; give the code a factor ref if Health enrolment should anchor through rule 4.
  - A12: a pending email code from the previous build has no purpose and verifies for nothing (ten minutes at most). `EmailTemplate::AccountLinkCode` is the `sso_link` mail; A13 sends it. `setup_link` is added with phase D.
- **Built 30 Oct as A13 `9a61b07` and A13a `4dcbee6`.** What they chose or left, where the design was silent:
  - Migrations 068 (`sso_link_pending`, `health_step_up_proofs.method`) and 069 (`sso_login_states.reauth_session_id`, `reauth_purpose`; `health_step_up_proofs.sso_org_id`). The page to return to after a re-authentication is the login state's existing `redirect_uri`.
  - Pending link: `identity` also keeps the IdP's `external_id` (the legacy seat mirror needs it), no address. The e-mail code goes to the account's first verified address on a verified domain of the org. A proof moves an account that had another subject at the same IdP key to the new one (one subject per account per IdP key); a proof of an account whose link already names the subject keeps the link (reassigned NameID).
  - Limits use fixed windows (a counter per window number) in Dragonfly, own keys, no cache refuses the proof. `accounts_over_monthly_limit` counts accounts that reached the 30-day stop in the current 30-day window. Alerts: audit event (the `Security.Alert` push) always; e-mail only to addresses outside the org's verified domains, owners included (T12), and for `sso_proof_failed` only the first failure of the hour. The console banner and people-page count in `web/` are not built (A20 or B9).
  - Step-up: `organization_id` is required for the anchored purposes (a bound session names its own or none). A19's `sso_link_remove` proof is not tied to the org it was minted for (no column); A19 should check anchoring at spend if that matters. A bound session steps up only for `emergency_access`, `billing_cancel`, `billing_refund` and `sso_session_widen`, never by a code, and its passkey challenge offers only passkeys anchored for its org. Its proof records `sso_org_id` and the method.
  - IdP re-authentication: the claim is stored in `temp_data`; the proof is minted at claim, not at the callback, so no proof secret is stored. A refusal after the state is read is `303 <return_to>#reauth_error=<code>` (`idp_reauth_not_fresh`, or `sso_failed` for a wrong subject or a session that ended); earlier errors use the sign-in page. `ReauthStepUp` is audited and mailed at claim. `/internal/step-up/consume` answers `204` as before, and `200 {"sso_org_id"}` for a proof a bound session made. Keycloak was not run (no containers on this machine): the `ForceAuthn` request and the `AuthnInstant` rules are tested against the in-process IdP only.

- **Built 30 Oct as A18 `1246105`, A19 `d1aadc2`, an A17 follow-up `c657a98` and A20 `f466cf8`.** What they chose or left, where the design was silent or differed:
  - A18: optional `PLATFORM_ALERT_EMAIL` (no address existed); the capped-start e-mail is once an hour per organization. The metric is `treato_id_sso_start_capped_total{org}` (process-local). The per-organization rate limit answers `429 sso_busy`. 1200 starts a minute is at most 12,000 per 10-minute bucket, so with a shared cache the 20,000 pending cap cannot be reached through that rate; it bites only when limits fall back to per-process counters across replicas. Pick a lower cap or a higher org rate if the cap is meant to be reachable.
  - A19: migration 070 adds `health_step_up_proofs.anchor_org_id` (not in the commit table): `complete_step_up` records the organization the factor was checked against and `DELETE /account/sso-links/:org_id` spends only a proof anchored for that organization (the A13 note's "check anchoring at spend"). Removing a link, and an e-mail address leaving an account, also end the account's sessions bound to that organization. The departure rule is unconditional: another address on the same domain does not keep the link. A managed account may remove its own link. The deletion lives in storage (`detach`, `move_to_user`, `change_contact_unlinking`, and `delete_on_email_departure_in` for the e-mail change, which deletes before it updates), so a new removal path through those calls is covered; a new SQL path that edits `user_credentials` directly is not.
  - A17 follow-up: `/identify` now carries `sso: {org_slug, org_name, required}` for `status: "sso"`, as the route table lists (§A.14's text and A17 had left it out; the page needs the slug).
  - A20: **contradiction to settle.** §A.1 step 5 has the page choose `use` by `initiated`, which only the spent handoff reveals. The page chooses from what its tab parked (an OAuth request: `authorize`; none: `web_session`), so a portal-started sign-in in a tab that holds a fresh OAuth request is `invalid_handoff` (spent) and the person retries. Recommended fix if that matters: let `POST /sso/handoff` accept `use: "auto"` and answer `authorize` for an SP-initiated sign-in with a `flow_id`, `web_session` otherwise. A `web_session` handoff with a `flow_id` finishes as an account sign-in when the tab parked nothing. The proof secret is kept in memory (scrubbed from the URL), so a reload of the confirm page restarts the sign-in. The enrolment token (`enroll_token`) path is built but was not exercised against a backend.
  - `ENTERPRISE_SSO_ENABLED` is unchanged (still the backendgo launch condition).

- **Built 30 Oct as B0a `a4f8be1`, B1 `eb5b527` and B2 `c55bb12`** (local `main`, not pushed). What they chose or left, where the plan was silent or differed:
  - B0a: the page sends `auto` with the tab's parked `flow_id` and tells the two answers apart by whether a refresh token came back (an access token only is the `authorize` answer). A `flow_id` longer than the token cap is `invalid_handoff` without spending the row. A20's "contradiction to settle" is closed.
  - B1: migration 071 as planned. The audit key of a draft save, discard and approval is the existing `Organization.Sso.Configured` (`metadata.change`), which fires no hook; B3a adds the approval keys. `change_class` of a draft that changes nothing is `approval` (no fields means nothing to wave through). The legacy slug-lock error keeps its legacy body (the text, no code). Console: `SsoDraftBar` (diff, Publish, Discard, each with the console proof for a platform admin) in the SSO tab; no new `web/src/lib/api/orgs.ts` code, the calls live beside the other `orgApi` calls in `api.ts`. Tests that configure and sign in go through a wrapper that publishes (`test_support::publish_draft`).
  - B2: migration 072. The test start skips the console proof (it changes nothing) and the launch gate; a platform admin acting by power is exempt from the hour budget like an owner. A draft that was saved again, or a live connection that changed, between the start and the answer is a `failed` result (`draft_changed`, `live_changed`), not a test of the wrong version. `tested_at` of `GET .../sso` and `tested` of the draft read a verified result of that version at any target (a test of the draft that became the live version counts). The IdP's refusal at the OIDC callback of a test is a failed result `idp_error` only when the browser holds the binding cookie. **Residual:** an administrator who points a draft at an IdP they control can assert any address on the organization's verified domains and read the verdict (`would_need_proof` says an account holds it). They already control those domains, and the gate refuses every other domain before accounts are looked at.
  - Not done yet and listed for the next commits: `submit`, owner-only `approve` with the anchored step-up, the status route and banner (B3a); the console's test button and result rows (B9).

- **Built 30 Oct as B3a, B3b, B3c and B4, in one commit** (local `main`, not pushed). They were built in one tree and tested together, so they landed together. What they chose or left, where the plan was silent or differed:
  - B3a: migration 073. `approve` answers `{version, key_changed}`. Removal (`DELETE .../sso`) takes the owner and the anchored `sso_config_approve` proof for every caller, owners included; the console proof `OrgSsoChange` no longer applies to it. The request mail is `EmailTemplate::SsoChangeRequested` (fields by name, a secret only as "changed"). Submit and discard audit `Organization.Sso.ChangeSubmitted` and `.ChangeDiscarded` (no hook); approval and removal raise `ChangeApproved` and `Removed` (owners, `Security.Alert`). **Until B9 the console cannot publish or remove a connection:** its Publish button calls `approve` without a submit or an anchored proof (`409 draft_not_submitted`), and Remove sends the console proof (`403`).
  - B3b: migration 074. QB1's approval at verification needs `enterprise_started_at` unset; from the first draft an owner approves. A row inserted already verified (`create_domain_verification`, seeds and tests) is approved **and enforced**, as the migration leaves rows verified before it. Removing an unapproved domain deletes no links: only an approved domain admits a new link. The domain list answers `approved`, `approved_at` and `enforced`.
  - B3c: `OrganizationStore::set_domain_enforced` exists for B5a; nothing in the API calls it yet. **Until B5a, `enforce_sso` has no effect on a domain verified after migration 074**, because nothing sets `enforced` on it. Tests seed governing, enforced domains through `test_support::govern_domain`.
  - B4: migration 075 as planned. `sso_key::connection_idp_key` is the one derivation; the OIDC callback keys on the configured issuer, normalised, not on the ID token's issuer (discovery already binds the two). Classes are computed in SQL from one privileged-account condition shared with `is_privileged_account` (`organizations::privileged_account_sql`). The audit keys `Organization.Sso.KeyChanged` (metadata `version`, never a key) and `.LinksCarried` (classes, count) fire `Security.Alert` to owners. `status.key_change` is `{version, approved_at, open, counts, carried_at, closed}`. The carry-over claims the open row in the proof's transaction, so two concurrent carry-overs cannot both copy. The test-only `sso_draft::publish` records no key change.
  - Next: B6, then B5a (the policy route that sets `enforced`), B5b, B7, B8; B9 rewires the console's Publish and Remove.

- **Built 30 Oct as B6, B5a and B5b** (local `main`, not pushed). What they chose or left:
  - B6: configure takes `idp_enforces_mfa` (SAML and OIDC) and `mfa_context_classes` (SAML: trimmed, de-duplicated, at most 16 of at most 256 characters, else `400 invalid_mfa_context_classes`); a request that leaves either out keeps the previous value, and a metadata refresh keeps both. `decide` and `decide_after_proof` read the attestation from the connection signed in through (the draft in a dry run); `require_org_mfa` reads it from the live connection, for a session bound to that organization only. The session's `amr` is unchanged. `PUT /admin/organizations/:id/mfa-required` answers `409 idp_mfa_unproven` when turning MFA on over a live connection with neither the attestation nor a verified live-version test showing `idp_mfa` in 30 days (`SsoTestStore::last_idp_mfa_at`), unless `confirm_lockout`; with no connection it checks nothing.
  - B5a: `GET` and `PUT /organizations/:id/policy` (`handlers/sso_policy.rs`). `confirm` is a list of accepted warnings (`["platform_staff_on_domain"]`). Refusals come in a fixed order and the route returns the first: `invalid_default_role`, `sso_not_live`, `sso_not_tested`, `no_live_link`, `owner_stranded`, `platform_staff_on_domain`, `idp_mfa_unproven`. A dry run lists them all as codes. The write locks the organization row in the proof's transaction and answers `409 policy_changed` if the settings or MFA moved since the checks; it rewrites `domain_verifications.enforced` for every approved row. "Platform staff" is an account with a console role or a global role; `stranded_staff` (QB9) is computed for the dry run only. A `default_role`-only change needs an owner but no proof. `Organization.Policy.Updated` raises `PolicyUpdated` to owners (field names only).
  - B5b: the legacy `PUT` takes a `SettingsPatch` and writes through `update_profile_and_settings_in` in the proof's transaction. **A platform admin now needs the `sso_policy_change` proof here too** (A15 let console power through without one). The console's sign-in dialog calls the policy route, shows the dry run's lines, and asks for the anchored proof (`sso_policy_change` is factor-only in `StepUpFields`). The A15 tests now set up a live, tested, linked connection before they reach `owner_stranded`.
  - Next: B7 (session cap), B8 (certificate notices), B9 (console approval, domains, key change, MFA fields).

- **Built 30 Oct as B7 and B8** (local `main`, not pushed). What they chose or left:
  - B7: `OrganizationSettings.session_cap_hours` and `session_idle_minutes` are set only through the policy route (security fields, `400 invalid_session_cap`); the legacy `PUT`'s `SettingsPatch` does not carry them, so it keeps them as stored. `SessionStore::create_in` reads the limits of `COALESCE(sso_org_id, org_id)` with one extra query on the same connection and stamps `org_cap_at`, `org_idle_secs` and `expires_at`. `set_org` keeps the stricter of the old and new stamps. `update` never writes them. A cap change in the policy route calls `restamp_org_in` in the policy's transaction for every live session with `sso_org_id` or `org_id` equal to the org (relaxing allowed). `refreshed_expiry` refuses a session idle past the org limit even when it carries `absolute_expires_at`. **Not covered, as designed:** Health sessions (`HealthStore::insert_session`). Every other creation path goes through `create`/`create_in` (the only other `INSERT INTO sessions` is Health's); the tests cover the store, not each handler. **Residual:** a refresh that read the session just before a restamp can still write the later expiry it computed; the next request after that refresh honours the stamp.
  - B8: migration 076. `handlers/sso_cert_notice.rs` runs five minutes after boot and then daily (a deploy more often than daily must not starve it; the claim rows keep a rerun from mailing twice). The newest certificate decides; thresholds 30, 14, 7, 1 and 0 (expired), days rounded up. The mail is `EmailTemplate::SsoCertificateExpiring` to every verified address of every owner. A failed send releases that threshold's claim; owners mailed before the failure in the same run may get it twice. The test entry point `run_among` limits a pass to given organizations, because tests share one database.
  - Next: B9 (console approval, domains, key change, MFA fields, session cap).

### Phases B, E, D, C (design level; each starts with a readiness addendum)

*   **B:** B0 readiness addendum; B1 drafts with versions (configure and refresh write the draft);
    B2 test sign-ins (draft and live), test budget exemptions; B3 approval-class changes and domains,
    anchored-only approval step-up, banner, diff, emails; B4 IdP key change and carry-over; B5 policy
    route with stranded-owner, MFA and live-link checks, legacy `PUT` merge with its console dialog;
    B6 org MFA with SSO; B7 session cap at every creation site; B8 certificate-expiry job; B9 UI.
*   **E:** E0 `scim_v2` spike or fallback types; E-readiness addendum; E1 tables, provenance carried
    through legacy mirroring, suspension source, `_in` variants; E2 middleware, `SCIM_ENABLED`, token
    step-up, failed-auth limiter, negative cache; E3 Users; E4 `LinkWithoutProof`; E5 observing,
    authoritative, paused, dry run, exemptions; E6 deactivation (Q1 rule); E7 Groups and the
    recompute worker; E8 mappings and `sync_idp_roles`; E9 audit (`record_event_in`), erasure,
    retention with `legal_basis`, metrics; E10 directory view; E11 conformance.
*   **D:** D0 readiness addendum with M-D SQL; D1 tables and store; D2 issue, list, revoke; D3 portal
    session (code, cookie, lock); D4 domain, draft, test and submit through B's cores; D5 SCIM step;
    D6 `/org-setup` wizard.
*   **C:** C0 readiness addendum with M-E SQL; C1 lazy SP key; C2 signed AuthnRequests with an
    in-process signature test.

### Phase B (commit level)

**B0 readiness addendum, revision 2.** Written 30 Oct 2026 against local `main` at `3793071`;
revision 2 applies two fresh-context reviews (`.egm/phase-b-reviews.md`) and five decisions the
founder delegated (QB5, QB6, QB11 to QB13). Line hints are to that commit; the readiness rule of
phase A applies (re-grep call sites, constructors, JSON-asserting and pinned-column tests per commit).
Each commit passes the repo gates, adds a test that fails first, runs `security-review` for handler,
auth and storage changes, and loads `auth-ui` for `web/`; DB tests use `treato_test_*` with
`TREATO_REQUIRE_DB=1`; nothing is pushed. No feature flag: B's routes are admin routes and
`ENTERPRISE_SSO_ENABLED` stays the launch condition for sign-in only. **B1 to B8 change the approve
and policy flows before the console can drive them (B9): nothing deploys until B9 has landed**, which
the hold on pushes (parity plan) already requires.

**What phase A provides.** `sso_flow::{resolve, decide, decide_after_proof, commit}` (pure `decide`);
`sso_links` with `LinkedVia::Carried`; `factor_anchor::{load_user_factors, anchor_context,
is_anchored, is_anchored_for_org}`; `ANCHORED_STEP_UP_PURPOSES`, `spend_account_proof_for_org_in`
(never a no-op, checks `anchor_org_id`) and `anchor_org`; the route-policy table with deny by default;
`org_owner_guard::{stranded_owners, can_break_glass}`; `security_alert` (`AlertKind`, `owners`,
`raise_links_deleted`) and `EmailService::send_owner_security_notice` (`email.rs` 291); the reauth
pattern for a login state with a purpose (`Start.reauth`, `begin_in_org`, `ReauthState::of`,
`valid_return_to`), which B2 copies for tests; `enterprise_started_at`; `link-status`;
`sessions.org_cap_at` and `org_idle_secs` (NULL).

**What B changes in what A built, or finds missing** (corrected below; none is a product choice):
`organizations.sso_config` is live and `OrganizationStore::update_organization` (storage 409) writes the
whole row, `sso_config` included, so a stale read-modify-write would undo an approval; the legacy
`PUT` replaces `OrganizationSettings` whole; `org_cap_at` and `org_idle_secs` are not on `Session` or
in `SESSION_COLUMNS`; `VerifiedSamlIdentity` has no `authn_context_class_ref`; there is no
domain-removal route; `DELETE .../sso` (`remove_sso`) needs no approval and, with `enforce_sso` on and
no connection, `org_sign_in::decide` stops enforcing, so an admin could lift enforcement by removing
the connection; the ACS and OIDC callback check the gate and the live config before reading the
login state (`sso_saml.rs` 841-851, `sso_oidc.rs` 697-707) and `begin_in_org` needs a live config
(`sso.rs` 1547).

**Rules for every B commit.**
*   **Live means approved.** `organizations.sso_config` is written only by approval (B3a, and B1's
    interim publish), removal, and secret rotation (`secrets.rs` `rotate_sso` 498-521, same value
    re-sealed, compare-and-swap, no version change), through `publish_draft_in` and `remove_live_in`.
    The legacy `PUT`, configure and refresh use narrow writers that never touch `sso_config` (B1).
*   **Versions never repeat.** `organizations.sso_version_seq` (BIGINT) is bumped by every draft
    write and is the draft's `version`; approval sets `sso_config_version` (BIGINT) to the approved
    draft's version (0 for a connection that existed before B). The ETag of a draft is the decimal
    version in quotes. A test result names a version, so "tested in 30 days" means a verified test of
    the live version, run against the draft before approval or the live connection after.
*   **Cores take an `Actor`** (`User(id)`, `PlatformAdmin(id)`; phase D adds `SetupLink(id)`):
    `save_draft`, `run_test`, `submit`, `discard`, `add_domain`. Authorization stays in the handlers.
    Approval, carry-over, domain approval and removal of an approved domain, and policy are owner or
    platform admin only and take no setup-link actor.
*   **Approval purposes are anchored and never IdP-re-authentication.** New purposes
    `sso_config_approve`, `sso_domain_approve`, `sso_policy_change`, `sso_links_carry` go in
    `valid_step_up_purpose` and `ANCHORED_STEP_UP_PURPOSES` (`crates/common/src/mobile_auth.rs`
    ~120-150) and are spent with `spend_account_proof_for_org_in`. They accept a passkey or the
    authenticator app only (`step_up.rs` 329-334 refuses a code), so an owner with neither cannot
    use them; `GET .../sso/status` says so (`can_approve`). `bound_session_may_step_up` stays as is,
    so a bound session cannot mint them. Every B write route is `Refuse` for a bound session.
*   **Security fields.** `enforce_sso`, `allow_password_login`, `auto_provision_users`,
    `mfa_required`, `enforced_domains`, `session_cap_hours`, `session_idle_minutes`. (`default_role`,
    name and slug are not: A15's `invalid_default_role` stays and any admin may rename.) Changing any
    needs an owner (`owner_id` or Owner seat) or a platform admin, and `sso_policy_change`; a request
    that leaves every one at its stored value needs neither. One core, `check_policy_change`, serves
    the policy route and the legacy `PUT`. Its checks run by trigger, not on every write:

    | Change | Checks (refusal) |
    |---|---|
    | `enforce_sso` off to on; a domain added to `enforced_domains` while `enforce_sso` is on; `allow_password_login` true to false while enforcement is active | live connection (`sso_not_live`); a verified test of the live version in 30 days (`sso_not_tested`); the caller has a link under the live key unless a platform admin (`no_live_link`); no stranded owner (`owner_stranded`); platform staff on an enforced domain, unless `confirm` has it (`platform_staff_on_domain`) |
    | `mfa_required` off to on, when the org has a live connection | an `idp_mfa` proof: a verified live-version test with `idp_mfa` in 30 days, or the attestation (`idp_mfa_unproven`); with no connection, none |
    | everything else (`auto_provision_users`, turning enforcement or MFA off, cap fields, a plain domain removal from `enforced_domains`) | owner and step-up only; cap values are range-checked (`invalid_session_cap`) |

    "Enforcement is active" is `org_sign_in::enforcement_active(org, domains)`: B3a defines it as
    `settings.enforce_sso` with a live connection; B3c narrows it to also need an enforced approved
    domain. B3a's `409 sso_enforced` and QB4 read this one helper.
*   **Audit and alerts.** New keys, registered in `audit.rs` and the `webhook.rs` table (~690) and,
    for those that fire no hook, listed in `EVENT_ONLY` (`audit.rs` 441): `Organization.Sso.
    {ChangeSubmitted, ChangeDiscarded, TestRun}` and `Organization.Domain.Removed` are event-only;
    `Organization.Sso.{ChangeApproved, KeyChanged, LinksCarried, Removed}`, `Organization.Domain.
    Approved` and `Organization.Policy.Updated` map to `Security.Alert`, each with an `AlertKind`
    variant (`security_alert.rs` 26-88: audience owners, fixed text, T12 recipients). Metadata holds
    field names, never values. The approval-request mail (`ChangeSubmitted`) is not an alert: it has
    its own `EmailService::send_owner_change_notice`, carries the diff with non-secret values and a
    secret only as "changed", and also goes to an owner's address on the org's own domain (QB10).
*   **No app endpoint changes shape.** B adds no field or code an app calls. App-visible effects are
    narrower: a domain governs only once approved (B3b), `enforce_sso` only on enforced domains (B3c),
    and a session may end earlier (B7). `/identify` keeps its body; `sso.required` can be `false` for
    an approved, unenforced domain.
*   **Read rule for the new GETs** (`sso/draft`, `sso/tests`, `sso/status`, `policy`): owner, admin
    or platform admin of the org (`require_org_admin`), all `AllowInOrg`. `GET .../sso` is unchanged
    (any member, `require_member`) and returns no draft.

**Decisions.** *Decided (founder's delegate, 30 Oct 2026)*: QB5, QB6, QB11, QB12, QB13. *Recommended
defaults, open until the founder says otherwise:* the rest.
*   **QB1. Domain approval for orgs with no enterprise start** (every clinic today). Recommendation:
    a domain verified while `enterprise_started_at IS NULL` is approved in the same transaction that
    verifies it (`approved_by` NULL); from the first draft, or a setup link (phase D sets it first),
    new domains wait for an owner. Clinic onboarding and JIT are unchanged.
*   **QB2. What `domains.enforced` gates.** Recommendation: only the first branch of `decide`
    (`enforce_sso && has_sso && !fallback`). The password-off branch, org MFA and JIT follow
    approval. New approved domains start unenforced; backfilled ones start enforced.
*   **QB3. Certificate-only SAML metadata refresh.** Recommendation: keep the design (approval-class);
    B8's 30-day notice is the lead time. OIDC discovery refresh stores nothing today and stays live
    with no approval (B1).
*   **QB4. Approving an untested draft while enforcement is active.** Recommendation: refuse
    (`409 draft_not_tested`); otherwise the diff says "not tested".
*   **QB5. Test budget and launch gate. Decided.** Admins get 10 test starts per org per hour
    (`429 sso_test_budget`); owners and platform admins are exempt from that budget. The protected
    start route gets its own per-IP limit, `named("sso_test_ip", 30, 3600)`, owners included (the
    public `sso` tier covers only `/sso/...` paths). Test starts skip `ENTERPRISE_SSO_ENABLED` and
    A.16's cap: a test creates no session, so no token reaches backendgo.
*   **QB6. Session cap. Decided.** `session_cap_hours` 1 to 720 and `session_idle_minutes` 5 to 1440
    (0 = none), shortening only (never beyond the client's own lifetime), for sessions with
    `sso_org_id` or `org_id` equal to the org. Both are security fields: only owners and platform
    admins set or relax them, through the policy route with `sso_policy_change`. **Never relax:**
    `set_org` and widening keep the strictest cap stamped so far; only a policy change restamps.
*   **QB7. Where owners approve.** Recommendation: a new owner-and-admin tab "Single sign-on" on the
    account org page and the same component in the console SSO tab.
*   **QB8. Carry-over defaults.** Recommendation: `other` and `migrated` pre-selected; `owner`,
    `admin` and `privileged` unchecked, so those accounts prove again with an anchored factor.
*   **QB9. "Stranded staff" in the enforcement dialog.** Recommendation: active accounts on the
    org's approved domains that are privileged (`is_privileged_account`) with no link under the live
    key and no anchored passkey or TOTP. Informational, never blocking. Stranded owners block.
*   **QB10. Approval-request mail to org-domain owner addresses (T12).** Recommendation: send it;
    the banner is the backstop for an owner whose only address is the hospital's.
*   **QB11. Org MFA through the policy route. Decided.** Owners set and clear `mfa_required` with
    `sso_policy_change`; admins may not; platform admins keep `PUT /admin/organizations/:id/
    mfa-required`, which gains the B6 proof check and `confirm_lockout`. The policy route has no
    `confirm_lockout`.
*   **QB12. Self-approval. Decided.** An owner may approve a draft they submitted; single-owner
    clinics are the norm. Approval always needs the anchored step-up at approval time, for owners and
    platform admins alike.
*   **QB13. Legacy `PUT /organizations/:id` (B5b). Decided.** Security fields there need the same
    owner or platform admin and `sso_policy_change` as the policy route; fields the body does not
    send keep their stored values. Grep of 30 Oct 2026: no caller in `treato-website`,
    `treato-clinic`, `treato-m-new` or `treato-health`, and none in `backendgo` code (its
    `docs/TREATO_AUTH_INTEGRATION.md` 2454-2512, 2627 only describes the configure and member
    routes). The only caller is the console (`Organizations.tsx`). A phone-only owner without a
    passkey or authenticator app can no longer change these fields (A15 let them); they could not
    enforce SSO either (stranded), and enrol one first.

**Landing order:** B0a, B1, B2, B3a, B3b, B3c, B4, **B6**, B5a, B5b, B7, B8, B9. B6 precedes B5
because the policy route reads its attestation field; B5b (merge) precedes B7 so a console that
resends the old four-field object cannot reset the cap fields.

#### Data model (phase B, in commit order)

Next free number is `071`; numbers are taken at commit time; each file has a manual rollback note.

| Commit | Migration | Contents |
|---|---|---|
| B1 | `071_sso_drafts.sql` | `organizations`: `sso_config_version BIGINT NOT NULL DEFAULT 0`, `sso_version_seq BIGINT NOT NULL DEFAULT 0`, `sso_approved_at TIMESTAMPTZ`, `sso_approved_by UUID` (existing SSO orgs: version 0, `sso_approved_at = NOW()`, by NULL); `sso_config_drafts (organization_id UUID PRIMARY KEY REFERENCES organizations ON DELETE CASCADE, version BIGINT NOT NULL, base_version BIGINT NOT NULL, config JSONB NOT NULL, created_by UUID, updated_by UUID, created_at, updated_at)`; `config` holds the secret keys sealed with AAD `sso_config_draft:<org_id>` (`secrets.rs` 45 gets `aad_sso_config_draft`); secret rotation and status cover it (`STORE_SSO_DRAFT` beside `STORE_SSO` 26, the status count ~262, `rotate_all` 307, a `rotate_sso_drafts` pass) |
| B2 | `<n>_sso_tests.sql` | `sso_test_results (id UUID PK, organization_id CASCADE, target TEXT CHECK (draft, live), version BIGINT NOT NULL, actor_id UUID, status TEXT CHECK (verified, failed), reason TEXT, idp_mfa BOOLEAN, result JSONB NOT NULL, created_at)`, index `(organization_id, created_at DESC)`, the 20 newest rows per org kept (pruned on insert); `sso_login_states.test_target TEXT`, `test_version BIGINT`, `test_actor_id UUID` (as 069 did for reauth) |
| B3a | `<n>_sso_approval.sql` | `sso_config_drafts.status TEXT NOT NULL DEFAULT 'editing' CHECK (editing, submitted)`, `submitted_by UUID`, `submitted_at TIMESTAMPTZ` |
| B3b | `<n>_domain_approval.sql` | `domain_verifications.approved_at TIMESTAMPTZ`, `approved_by UUID`, `enforced BOOLEAN NOT NULL DEFAULT FALSE`; backfill: every `verified` row gets `approved_at = COALESCE(verified_at, NOW())`, `enforced = TRUE`; `organization_jit_domains.verified` is untouched for those rows |
| B4 | `<n>_sso_key_changes.sql` | `sso_key_changes (id UUID PK, organization_id CASCADE, old_idp_key TEXT, new_idp_key TEXT, version BIGINT, approved_by UUID, approved_at, carried_at TIMESTAMPTZ, carried_by UUID, carried JSONB)`, a unique partial index for one open (`carried_at IS NULL`) change per org; and the OIDC issuer normalisation: `sso_links.idp_key` and `sso_link_pending.idp_key` of `oidc\|<issuer>/\|<client>` lose the trailing `/` (a duplicate under the stripped key is deleted, counted in a `NOTICE`) |
| B8 | `<n>_sso_cert_notices.sql` | `sso_cert_notices (organization_id CASCADE, cert_sha256 TEXT, threshold_days INT, sent_at TIMESTAMPTZ, PRIMARY KEY (organization_id, cert_sha256, threshold_days))` |

B5, B6 and B7 need no migration: `OrganizationSettings` (`organization.rs` 105) gains
`session_cap_hours` and `session_idle_minutes` (`u32`, default 0, under the struct's
`#[serde(default)]`); `SamlConfig` gains `idp_enforces_mfa: bool` and `mfa_context_classes:
Vec<String>`, `OidcConfig` gains `idp_enforces_mfa` (all `#[serde(default)]`). The legacy `PUT` reads
`settings` as its own `SettingsPatch` type (every field `Option`), since `OrganizationSettings`
defaults absent fields.

#### Commits

| # | What | Test that fails first | Files and line hints (30 Oct `main`) |
|---|---|---|---|
| B0a | The A20 gap. `POST /sso/handoff` accepts `use: "auto"` and an optional `flow_id` (the tab's parked one). **Evaluated and included:** the page cannot know `initiated` before the handoff is spent (§A.1 step 5 asks it to), so the choice moves to the server; it is additive, on the hosted-page API, not an app route. No separate read: the existing `DELETE ... RETURNING` takes the row, and the choice is made on the row it returned, in the same transaction, before any rotation. `idp` gives `web_session`; `sp` whose row has no `flow_id` gives `web_session` (never `authorize`); `sp` with a row `flow_id` equal to the request's gives `authorize`; `sp` with no request `flow_id` gives `web_session`; `sp` with both set and different answers `409 handoff_other_tab`, the handoff spent (as today: the cookie is cleared on every answer, `sso_handoff.rs` 101-103, and the secret is only in the other tab's fragment, so a row kept would be unreachable). A cookie mismatch is spent and `invalid_handoff` as today. The two existing values behave as before. Amends §A.1 steps 4 and 5 | an IdP-initiated handoff consumed with `use: "auto"` in a tab that parked an OAuth request answers a refresh-token pair (today the page sends `authorize` and gets `400 invalid_handoff`); an `sp` handoff with its own `flow_id` answers an access token and no refresh token; an `sp` row with a NULL `flow_id` and a request `flow_id` answers `web_session`; two different `flow_id`s are `409`; concurrent consumes: one wins | `sso_handoff.rs` (`HandoffRequest` 46, `Use` 78, `consume` 107-); `web/src/pages/auth/SsoFinish.tsx`, `web/src/lib/{oauth,api-helpers}.ts`; the A20 Vitest and handoff tests. `SsoHandoffStore` is unchanged |
| B1 | Drafts with versions. Configure and SAML refresh write the draft (If-Match: the first write needs none, a later one `428 draft_version_required`, a stale one `412 draft_version_mismatch`; the base is the draft, else the live config). **OIDC refresh stores nothing today and stays that way:** it re-reads discovery and keys for the draft if one exists, else the live config, with no approval (QB3). `GET .../sso/draft` and `DELETE .../sso/draft` (read rule above; delete by admin, owner or platform admin through the core). `diff(old, new)` and `change_class` (every change approval-class except `sign_requests` off to on). `enterprise_started_at` is set at the first draft write. Narrow writers replace `update_organization` in the `PUT`, configure and removal paths. The slug lock also holds while a draft exists (a SAML draft's entity id is built from the slug, `sso_saml.rs` 334; `sso.rs` 379 checks only the live config). `publish_draft_in` runs `UPDATE organizations SET sso_config = $new, sso_config_version = $draft_version WHERE id = $1 AND sso_config_version = $base_version`, after the draft's version is checked against `If-Match`; either miss is `409 draft_changed`. **Removal** (`remove_live_in`) sets `sso_config` NULL, keeps `sso_config_version` and `sso_version_seq`, deletes the draft, keeps test rows, closes an open key change (B4), and leaves links dormant under their key. **Interim publish:** `POST .../sso/draft/approve` with today's authority (`require_org_admin`, console proof when acting by power), so the console keeps working until B3a; console forms say "Saved as draft vN" and offer Publish | configuring SAML or OIDC leaves `organizations.sso_config` unchanged and a sign-in still uses the old config until approve; a second draft write without `If-Match` is `428`; a concurrent `PUT /organizations/:id` rename and an approve lose neither the name nor the new config; the draft secret opens only with the draft AAD and the rotation pass re-seals it; a slug change is `slug_locked_by_sso` once a draft exists; `enterprise_started_at` is set by the first draft write; OIDC refresh stores nothing and works against a draft with no live config | storage `organizations.rs` (`update_organization` 409 stays for tests and seeds; new `update_profile_and_settings`, `publish_draft_in`, `remove_live_in`); new `crates/storage/src/sso_drafts.rs`; `secrets.rs` (26, 45, ~262, 307, 498-521); new `handlers/sso_draft.rs` (`Actor`, `save_draft`, `discard`, `publish`, `diff`, `change_class`); `sso_saml.rs` (`store_config` 301-378, `configure_saml` 408, `refresh_saml_metadata` 442), `sso_oidc.rs` (`configure` 368-468, `refresh_oidc_discovery` 470); `sso.rs` (`update_organization` 319-420, slug check 379, `get_sso_config` 578 adds `version`, `approved_at`, `tested_at`, `draft: {version, status}` for admins only, `remove_sso` 520); `routes.rs`, `route_policy.rs`; tests that configure and then sign in (`sso_saml_tests*`, `sso_oidc_tests*`, `sso_domain_tests.rs`) call a `publish_draft` helper in `test_support.rs`; `web/src/components/dashboard/{SamlSettings,OidcSettings}.tsx`, `web/src/lib/api/orgs.ts`. The configure routes have no caller in the app repositories (grep 30 Oct, QB13) |
| B2 | Test sign-ins. `POST .../sso/tests {target, return_to}` (owner, admin, platform admin; `return_to` through `sso_reauth::valid_return_to` 92) saves a login state with `test_target`, `test_version`, `test_actor_id` (the A13a pattern) and answers `{redirect}`; `begin_in_org` takes the config to use, because it demands a live one today (`sso.rs` 1547). **The callbacks are reordered:** the ACS and the OIDC callback read the state first (`consume_sso_state`); a test state skips `require_enabled` and the live-config check and loads the config it names (the draft, whose version must still match, else the live config); every other state keeps today's gate and checks. A new `sso_flow::dry_run(state, org_with_config, attempt)` runs `resolve` and `decide` on a clone of the org whose `sso_config` is the config under test (so B6's attestation is read from the draft) and never `commit` or `create_pending`. The verdict is stored as a masked result (`sso::mask_email` 152, attribute names, `idp_mfa`, verdict `would_sign_in`, `would_provision`, `would_need_proof`, `refused:<code>`) and the browser goes to `303 <return_to>#test=<id>`. A test is `verified` when the response verified and a subject and an address were mapped, whatever `decide` said about the tester. `GET .../sso/tests` follows the read rule. Budget per QB5 | with the org's `sso_config` NULL and a draft, a test through `Stub` still runs (no live connection); it leaves `users`, `sessions`, `sso_handoffs`, `sso_links`, `sso_link_pending` and `organization_members` row counts unchanged (a state whose `test_target` the store dropped would create a session, so the round trip is the test) and stores a masked result with the version; a draft test uses the draft's issuer while the live one differs; the 11th admin start in an hour is `429 sso_test_budget`, an owner's is not, the 31st start from one IP is `429`; a test start leaves `sso_pending:` untouched and works with the gate off | new `handlers/sso_test.rs` and `crates/storage/src/sso_tests.rs`; `sso_flow.rs` (`resolve` 286, `decide` 359, new `dry_run`); `sso.rs` (`Start` 1492, `begin_in_org` 1542); `sso_saml.rs` (`login` 566, `acs` 835, `start_mode` 1007), `sso_oidc.rs` (`login` 506, `callback` 691); `SsoLoginState` (`organization.rs` 376) and storage `save_sso_state` 1150, `consume_sso_state` 1178, `get_sso_state` 1194 and `SsoStateRow` 2272 (all gain the three columns; `RETURNING` and both `SELECT`s); `ratelimit.rs` (`named` 195: `sso_test`, `sso_test_ip`); audit key `TestRun` |
| B3a | Approval of connection changes. `submit` (admin, owner or platform admin; `If-Match`; freezes the version, a later write returns it to `editing`) mails every owner the field diff and raises the banner. `discard` is the same actors. `POST .../sso/draft/approve` (`If-Match`, `X-Treato-Step-Up` `sso_config_approve`; owner or platform admin, from an unbound session; QB12) replaces the interim guard: it requires `status = submitted`, copies the draft to live in one transaction (`sso_config_version` = draft version, `sso_approved_*`), deletes the draft, audits and alerts owners. Refused while enforcement is active and the draft has no verified test (QB4). `DELETE .../sso` needs the same owner step-up and is `409 sso_enforced` while enforcement is active. `GET .../sso/status` is the one banner source; `can_approve` is `load_user_factors` + `anchor_context` + `is_anchored` for the caller | an approval minted by an SMS code is `400 factor_proof_required`, by an unanchored passkey `403 factor_not_anchored`, and with `console_step_up_required` off it is still required; an admin who is not an owner gets `403 owner_required`; an approve of an `editing` draft is `409 draft_not_submitted`; a submit mails each owner a diff without the client secret; an approve with a stale version is `409 draft_changed`; an owner approving their own submit succeeds; an owner who signed up by phone and enrolled a passkey after the first draft can approve (A.9 rule 4); removing the connection while enforced is `409 sso_enforced` | `sso_draft.rs` (`submit`, `approve`), new `handlers/sso_approval.rs`; `sso.rs` (`remove_sso` 520); `crates/common/src/mobile_auth.rs` (purposes); `step_up.rs` (`complete_step_up` 290; no change expected, the list drives it); `EmailService::send_owner_change_notice` and its template (`crates/common/src/email.rs` 58); `security_alert.rs` (`AlertKind` 26-88, `owners`); `audit.rs` (`EVENT_ONLY` 441) and `webhook.rs`; `org_sign_in.rs` (`enforcement_active`); `route_policy.rs`. No web file: the console keeps B1's Publish until B9 |
| B3b | Domains: approval. A verified domain does not govern (HRD, policy, JIT, SSO domain gate, Health refusal) until approved; the claim check in `add_domain` still uses `verified`. `POST .../domains/:domain_id/approve` (`sso_domain_approve`, owner or platform admin); `DELETE .../domains/:domain_id` (an admin may remove an unapproved one, an owner an approved one with `sso_domain_approve`) deletes, in one transaction, the links of non-managed accounts on it (the managed-account skip of `sso_links.rs` 290-291), ends their bound sessions (`end_bound_sessions_in` 310, made `pub(crate)`), deletes the org's `organization_jit_domains` row for the domain, and raises `LinksDeleted` through `raise_links_deleted` (`security_alert.rs` 207). QB1: `verify_domain` approves in the same transaction as `mark_domain_verified`. `create_domain_verification` (storage 994) records approval for a row inserted already verified, so the ~15 test files that insert verified rows keep working. **`org_domains` splits** (`security_alert.rs` 310; callers: alert exclusion, T12, keeps the broad `verified` rule; the link-proof address, `sso_link.rs` 171, uses approved). Domain rows gain `approved`, `approved_at`, `enforced` | a verified, unapproved domain gives no `/identify` `status: "sso"`, `sso_domain_not_allowed` at the gate, no `governing_org`, no JIT match; approving it turns each on; the migration marks existing verified rows approved and enforced; removal deletes the links and ends the sessions of a non-managed account but not of a managed one and leaves no JIT match; a link-proof code never goes to an unapproved-domain address while an alert still excludes it | storage `organizations.rs` (`verified_domain_owner` 1069 stays; new `approved_domain_owner`; `mark_domain_verified` 1087; `create_domain_verification` 994; `set_jit_domains` 1907, `jit_org_for_email_domain` 1959); `sso.rs` (`verify_domain` 813, `list_domains` 922; new `handlers/sso_domain.rs` for approve and remove); `org_sign_in.rs` (`governing_org_for_domain` 237, `is_sso_governed_address` 200, `sso_org_for_address` 222); `sso_flow.rs` (`resolve` 336); `security_alert.rs` (`org_domains` 310); `sso_link.rs` (171); `jit.rs` (34); `sso_links.rs` (`delete_on_email_departure_in` 273 keeps `verified`: broader on purpose); `routes.rs`, `route_policy.rs`; `mfa_policy.rs` (87, 221) and `health_otp.rs` (230) follow through `governing_org` |
| B3c | Enforcement per domain. `decide(org, method, domain_enforced)`: only the first branch (`enforce_sso && has_sso && !fallback`, `org_sign_in.rs` 158) takes `domain_enforced`; the password-off branch and the `enforce_sso && !has_sso` warning do not (QB2). `governing_org_for_domain` returns `Governing { org, enforced }`; `/identify` `sso.required` and the `methods` list (`identify.rs` 129-143) read `enforce_sso && enforced`. `enforcement_active` gains "an enforced approved domain". Nothing sets `enforced` on a new domain until B5a | with `enforce_sso` on and two approved domains, a password, email-code, passkey and LDAP sign-in is refused on the enforced one and (code, passkey) allowed on the other; password-off still applies to both; break-glass follows; `/identify` `required` and `methods` differ by domain | `org_sign_in.rs` (`decide` 140, `require_org_sign_in*` 266-445, unit tests 468-600), the callers of `require_org_sign_in*` (`login.rs`, `otp.rs`, `phone.rs`, `email_otp.rs` 433-436 which also serves magic links, `social.rs`, `upstream.rs`, `passkey_login.rs`, `register_email.rs`), `identify.rs` (129-143, 189); `org_break_glass_tests.rs` |
| B4 | IdP key change and carry-over. `connection_idp_key(&SsoConfig)` is the one derivation (SAML `saml\|entity\|attr:X` or `nameid`, OIDC `oidc\|issuer\|client_id`), used by `link_key` and the OIDC callback too. **OIDC issuer:** both sides use `normalize_issuer` (trim, strip a trailing `/`, as discovery does, `upstream_oidc.rs` 1083), where the callback today keys on the token's issuer (`sso_oidc.rs` 848) and the configured one is only trimmed (140-159); the migration rewrites stored keys. Approving a draft whose key differs from the live one writes an `sso_key_changes` row in the same transaction and audits `KeyChanged`; old links stay in place and dormant (a link matches only under the live key, §A.4). A second key change supersedes the open one (its row closed as superseded; its links can no longer be carried). Remove-then-reconnect writes no key change (there is no live key to differ from; old links match again only if the same key returns). `POST .../sso/key-change/carry-over {classes}` (`sso_links_carry`, owner or platform admin) copies the links of the chosen classes to the new key (`linked_via = 'carried'`, conflicts skipped), once. Classes by precedence: `owner` (`owner_id` or Owner seat here), `admin` (Admin seat here), `privileged` (`is_privileged_account`, storage 378, anywhere else), `migrated`, `other`. `status` shows the five counts (QB8) | a linked account signs in under the old key, the draft is approved with a new entity id: the next sign-in is `NeedsProof` and `status.key_change` shows the counts; an account that is an admin of another org is counted `privileged`, not `other`; carry-over of `other` copies only those; a second carry-over is `409 already_carried`; a draft with the same key creates no row; `connection_idp_key` equals the key a Stub sign-in stores, **including an issuer configured with a trailing slash**; the migration test shows `/` rows rewritten | new `handlers/sso_key.rs`, `crates/storage/src/sso_key_changes.rs`; `sso_links.rs` (`carry_over_in`, `counts_by_class`); `sso_saml.rs` (`link_key` 708-754), `sso_oidc.rs` (848, `validate_issuer` 140); `sso_draft.rs` (`approve`); `routes.rs`, `route_policy.rs` |
| B6 | Org MFA with SSO (Q3). `SamlConfig.mfa_context_classes` and `idp_enforces_mfa` (OIDC: `idp_enforces_mfa`) are connection fields, approval-class. `VerifiedSamlIdentity.authn_context_class_refs: Vec<String>` (one per `AuthnStatement`; A.6 said A8 would add a single ref, it did not) feeds `idp_mfa`: any listed class in `mfa_context_classes` counts. The session's `amr` stays truthful: the attestation is not written as `idp_mfa`; `decide`, `decide_after_proof` and `require_org_mfa` read it from the org's live connection, only for `sso_org_id == org_id`. `PUT /admin/organizations/:id/mfa-required` refuses to turn MFA on with a live connection and no `idp_mfa` proof (30-day window as in B5a) unless the body carries `confirm_lockout: true` (QB11) | an org with `is_mfa_required` and an attesting connection admits a sign-in with no IdP signal, a non-attesting one answers `idp_mfa_required`; a bound session of another org gains nothing; an assertion with two statements, one class listed, sets `idp_mfa`; the admin route answers `409 idp_mfa_unproven` without proof and succeeds with `confirm_lockout` | `crates/auth/src/saml.rs` (`VerifiedSamlIdentity` 90, parse ~444); `organization.rs` (`SamlConfig` 136, `OidcConfig` 228); `sso_saml.rs` (`idp_mfa` 999), `sso_oidc.rs` (905); `sso_flow.rs` (`decide` 359, `decide_after_proof` 411); `mfa_policy.rs` (`require_org_mfa` 367); `sign_in_experience.rs` (`admin_set_org_mfa_required` 389); `diff` and `config_json` for the new fields |
| B5a | Policy route. `PUT .../policy` (owner or platform admin; `sso_policy_change` for any security-field change) merges `{enforce_sso, allow_password_login, auto_provision_users, default_role, mfa_required, enforced_domains, confirm, dry_run}` (all optional; absent keeps the stored value) through `check_policy_change` (table above), and writes `Organization.Policy.Updated`. `dry_run: true` writes nothing, needs no step-up and answers the counts for the dialog (`governed_accounts`, `stranded_owners`, `stranded_staff`, `blockers`, `warnings`). Errors as in the table, plus `403 owner_required`, `400 invalid_default_role`. `enforced_domains` must be approved domains; it sets `domain_verifications.enforced` in the same transaction | every refusal in the table with its trigger, and none outside it (a clinic with no SSO toggling `auto_provision_users` is not `sso_not_live`); a no-op write needs no step-up; an admin who is not an owner is `403`; an owner clears `mfa_required` with the step-up; `enforced_domains` with an unapproved domain is `400` | new `handlers/sso_policy.rs` (core, reuses `org_owner_guard::{stranded_owners, can_break_glass}`); storage `organizations.rs` (`set_enforced_domains_in`, existing `set_mfa_required`); `sso_links.rs` (`has_link`); `crates/common/src/mobile_auth.rs`; `routes.rs`, `route_policy.rs`; audit key |
| B5b | Legacy `PUT /organizations/:id` merges (QB13). `settings` is a `SettingsPatch` (absent keeps the stored value; A15's text said so, the code replaced), goes through `check_policy_change`, and needs `sso_policy_change` for security fields. The console dialog moves to the policy route with `dry_run` counts and the step-up field, in this commit. `org_owner_guard::guard_settings_change` becomes a thin caller of the core | a body of `{settings: {enforce_sso: true}}` leaves `allow_password_login`, `auto_provision_users` and `default_role` as stored (today it resets them); a security-field change without the proof is `403 step_up_required`; every B5a refusal also holds on this route; a name-only or no-op `PUT` is unchanged | `sso.rs` (`update_organization` 319-420, `UpdateOrganizationRequest` 81), `org_owner_guard.rs` (`guard_settings_change` 84); `web/src/pages/dashboard/Organizations.tsx` (`policyPending` ~82, 156), `web/src/lib/orgPolicy.ts` (`settingsWith`, `policyErrorText`), `web/src/lib/api/orgs.ts`; the A15 tests |
| B7 | Session cap (QB6). `OrganizationSettings` gets the two fields, validated in the policy core and settable only there (a security field). `Session` gets `org_cap_at` and `org_idle_secs`; `SESSION_COLUMNS` (`sessions.rs` 860), `SessionRow` 867-898, `From` 900-937 and the pinned test (`sessions_queries.rs` 163) move them from "own queries". **One choke point:** `SessionStore::create` 159 and `create_in` 170 (every `Session::new` caller goes through them: `login.rs`, `otp.rs`, `phone.rs`, `email_otp.rs`, `register_email.rs`, `social.rs`, `passkey_login.rs`, `device.rs`, `token.rs`, `sso_flow.rs`) stamp `org_cap_at = created_at + cap` and `org_idle_secs` from the org of `COALESCE(sso_org_id, org_id)`, and set `expires_at = LEAST(expires_at, org_cap_at)`. `set_org` (556, `/switch-org`) stamps the new org's values but keeps the stricter of old and new (never relaxes); widening (`clear_sso_binding_in` 535) leaves the stamps. `SessionStore::update` (224; `token.rs` 1064, 1084; `refresh.rs` 135) must not write the cap columns, or a read-modify-write would undo a stamp. `Session::absolute_deadline` and `refreshed_expiry` (`session.rs` 287, 296) apply the stamps, so `/token` refresh (`token.rs` 891), `POST /refresh` (storage 309), the browser cookie (`web_session.rs` 248, 287) and `convert_to_browser` (storage 396) honour them. A policy change restamps live sessions with one `UPDATE` (relaxing allowed there, owners only) that also sets `expires_at = LEAST(expires_at, org_cap_at, last_used + idle)`, so `middleware.rs` 118 (`is_expired`) refuses an over-cap session at once. **Health sessions are not covered, by design:** `HealthStore::insert_session` (`health.rs` 941, called 349 and 379) writes no binding, Health sessions are never bound (A10) and its refresh (398-480) never calls `refreshed_expiry`; the table test lists the path as unstamped | a table test over each creation path (through the store) shows the stamps on a bound session and none on the same user's unbound one, and none on a Health session; a refresh after the cap is `invalid_grant`, one after the idle limit too; tightening the cap makes the live session's bearer request `401` at once; `set_org` into an org with a weaker cap keeps the old stamps; a `SessionStore::update` after a stamp leaves it; `refreshed_expiry` unit cases; the pinned-column test names the two fields | `crates/common/src/session.rs` (80, 214, 287-309), `organization.rs` (105); storage `sessions.rs` (159, 170, 224, 396, 535, 556, 860-937); `sso_policy.rs` (restamp); `middleware.rs` (118); the `Session` literals in tests |
| B8 | Certificate-expiry job. A daily task spawned in `main.rs` beside the retention worker (~503-540): for each active org with a SAML connection, it takes the latest `notAfter` of the IdP certificates (an older certificate beside a newer one is a normal roll-over; `SamlConfig::signing_certificates` 172, expiries by a new `saml::certificate_expiries` that uses `parse_pem_certificates` 652 and `not_after` 676) and, at 30, 14, 7 or 1 days or once past, mails every owner (`security_alert::owners`, org-domain addresses included, QB10) once per `(org, certificate, threshold)`. A certificate first seen at 13 days records the 30-day threshold as sent without mail and mails the 14-day one. `INSERT ... ON CONFLICT DO NOTHING RETURNING` is the claim, so two replicas send one set; if the send fails the claim row is deleted and the next day retries (a partly sent set may repeat to some owners, logged). SP certificates join with C1 | with a fixed clock, a certificate 29 days out mails each owner once at the 30-day threshold and not again next day; first seen at 13 days: one mail, the 14-day one; at 6 days the 7-day mail; a rolled certificate (a later one present) mails nothing; an archived org and an OIDC org mail nothing; two concurrent runs send one set; a failed send is retried the next run; an expired certificate gets one "expired" mail | new `handlers/sso_cert_notice.rs` (`run_once(state, now)`), `crates/storage/src/sso_cert_notices.rs`; `crates/auth/src/saml.rs` (`certificate_expiries` beside `earliest_expiry` 686, SHA-256 of the DER by `openssl`); `main.rs`; `EmailService` and its template |
| B9 | UI (below) | Vitest for the new `web/src/lib` helpers (diff rows, error texts, purpose set); typecheck and build; screenshots at 1280 and 768, light and dark | `web/src/components/dashboard/`, `web/src/pages/account/{OrganizationSettings,OrgMembersTab}.tsx`, `web/src/pages/dashboard/Organizations.tsx`, `web/src/lib/api/{orgs,console}.ts`, `web/src/lib/orgPolicy.ts`, `web/scripts/mocks` (the screenshot mocks need the new endpoints) |

#### Routes (phase B)

Every route below is behind `auth_middleware`, is registered through `ProtectedRoutes` and declared in
`PROTECTED_ROUTES` (`route_policy.rs`), or the server will not boot. Writes are `Refuse` for an
SSO-bound session; reads are `AllowInOrg` (the handler's owner or admin check stays). Errors use
`ApiError::coded`. The read rule is in "Rules" above.

| Route | Request, answer | Bound policy |
|---|---|---|
| `POST .../sso/saml`, `.../sso/saml/refresh-metadata`, `.../sso/oidc` (changed) | as today, plus `If-Match`; the answer adds `draft: {version}` and an `ETag`; `428 draft_version_required`, `412 draft_version_mismatch` | `Refuse` (unchanged) |
| `POST .../sso/oidc/refresh` (changed) | stores nothing; probes the draft if one exists, else the live config | `Refuse` (unchanged) |
| `GET .../sso` (changed) | adds `version`, `approved_at`, `tested_at` and, for admins, `draft: {version, status}` | `AllowInOrg` (unchanged) |
| `GET .../sso/draft` | `200 {draft: null \| {version, base_version, status, config, diff, tested}}`, `ETag` | `AllowInOrg` |
| `DELETE .../sso/draft` | `If-Match`; `204` | `Refuse` |
| `POST .../sso/draft/submit` | `If-Match`; `204`; `409 draft_changed` | `Refuse` |
| `POST .../sso/draft/approve` | `If-Match`, `X-Treato-Step-Up` (`sso_config_approve`); `200 {version, key_change?}`; `403 owner_required`, `409 draft_changed`, `409 draft_not_submitted`, `409 draft_not_tested` | `Refuse` |
| `DELETE .../sso` (changed) | `X-Treato-Step-Up` (`sso_config_approve`), owner or platform admin; `409 sso_enforced` | `Refuse` (unchanged) |
| `POST .../sso/tests` | `{target: "draft"\|"live", return_to}`; `200 {redirect}`; `429 sso_test_budget` | `Refuse` |
| `GET .../sso/tests` | `200 {results: [{id, target, version, status, reason, idp_mfa, result, created_at}]}`, newest 10 | `AllowInOrg` |
| `GET .../sso/status` | `200 {live: {version, approved_at, tested_at, cert_expires_at}, draft: {version, status, tested}, pending: {draft, domains}, key_change: {old_key_kind, counts} \| null, can_approve}` | `AllowInOrg` |
| `POST .../domains/:domain_id/approve` | `X-Treato-Step-Up` (`sso_domain_approve`); `204` | `Refuse` |
| `DELETE .../domains/:domain_id` | an owner's removal of an approved domain needs `sso_domain_approve`; `204` | `Refuse` |
| `GET .../domains` (changed) | rows add `approved`, `approved_at`, `enforced` | `AllowInOrg` (unchanged) |
| `POST .../sso/key-change/carry-over` | `{classes: [...]}`, `X-Treato-Step-Up` (`sso_links_carry`); `200 {carried}`; `409 already_carried` | `Refuse` |
| `GET .../policy` | `200 {settings, is_mfa_required, enforced_domains}` | `AllowInOrg` |
| `PUT .../policy` | the B5a body, `X-Treato-Step-Up` (`sso_policy_change`); `200`, or with `dry_run` the counts | `Refuse` |
| `PUT /organizations/:org_id` (changed) | `settings` is a `SettingsPatch` merged through the same core; security fields need the step-up | `Refuse` (unchanged) |
| `PUT /admin/organizations/:org_id/mfa-required` (changed) | adds `confirm_lockout`; `409 idp_mfa_unproven` | admin router, refuses bound sessions already |
| `POST /sso/handoff` (B0a), ACS and callback | `use: "auto"`, `flow_id?`; `409 handoff_other_tab`; the callbacks also finish test states | public routes |

`PUT /profile` and `GET /organization-scopes` stay `Refuse`: no page of B calls them (the A7 note's
"revisit" is closed).

#### B9 UI scope

The console is a tool: rows over cards, short-noun titles, explanations in the footnote, no new
component where the soft kit has one (`.claude/skills/auth-ui/SKILL.md`, `web/SOFT_UI.md`); light and
dark, typecheck, a build to a temp directory, screenshots read.
*   **One status strip** at the top of the SSO tab (console) and of the new "Single sign-on" tab on the
    account org page (QB7): `Notice` and `TintTag`s for live (type, version, last tested), draft
    (version, tested, submitted), certificate expiry (from `status`), a key change waiting for
    carry-over, and, from A13's note, the link-proof pause banner and the count of accounts over the
    30-day limit (`link-status`, also a line on the people page, `OrgMembersTab.tsx`).
*   **Console SSO tab** (`SamlSettings`, `OidcSettings`): saves a draft, "Test sign-in" for draft and
    live with the masked result as `SoftRows` (address masked, attribute names, MFA seen), and the MFA
    help: Entra's SAML needs the `authnmethodsreferences` claim added, Entra OIDC needs the `amr`
    optional claim, otherwise tick "My IdP enforces MFA" (approval-class) (A8 note); the exact claim
    names are re-read from Microsoft's documentation at the commit, not taken from here.
*   **One shared `SsoApprovals` component** (both pages, owners and admins; admins see it read-only):
    the pending draft's field diff, Submit, Approve (factor-only step-up, `sso_config_approve`) and
    Discard; domains with Approve, Remove and the enforcement switch; the carry-over dialog with the
    five class counts (QB8). `FACTOR_ONLY` in `StepUpFields.tsx` gains the four purposes and the hook
    passes the organization id (as for `sso_link_remove`). `can_approve` false shows what to do (add a
    passkey or authenticator app), not a disabled button with no reason.
*   **Policy dialog** (replaces the A15 dialog): the same switches, org MFA, and the two session-cap
    fields; it always asks the server with `dry_run` first and shows governed accounts, stranded
    owners and stranded staff (QB9), the platform-staff confirmation, and the refusal texts.
*   **Not in B9:** setup-link screens (D), the directory view (E), signed requests (C).

#### Design text this addendum corrects

Builders follow this list where the earlier text disagrees with the phase A code.
*   §B "Session cap": the site list names `refresh`, `web_session` and `switch-org`, which create no
    session, and omits `login.rs`, `otp.rs`, `register_email.rs` and `device.rs`, which do. B7 stamps in
    the store, so no site can be missed; Health sessions are out by design.
*   §A.2 and the A4 migration say the cap columns are read by phase B; they are not on `Session` or in
    `SESSION_COLUMNS` today (B7 adds them).
*   §B "Approval" says "exempt from A.15's org cap": the cap is §A.16 (A.15 is the legacy `PUT` guard).
*   §A.15 says the legacy `PUT` "keeps merge semantics". It replaces the settings object whole
    (`sso.rs` 396 and `org_owner_guard.rs`' header); B5b makes it merge.
*   §A.5 part 4 lists "later org approvals" among the org-scoped purposes a bound session may step up
    for by IdP re-authentication. Approvals are not: they are anchored-only and `Refuse` for a bound
    session (B3), or the IdP could approve its own change.
*   §A.6 says `VerifiedSamlIdentity` gains `authn_context_class_ref`; A8 did not add it (B6 adds
    `authn_context_class_refs`).
*   §A.3's `decide(org, r, purpose)`: the code has no `purpose` parameter. B2 uses `dry_run` and leaves
    `decide` alone.
*   §A.1 step 5 asks the page to choose `use` by `initiated`; it cannot (B0a).
*   §B "Approval" lists changes by connection field and omits removal (`DELETE .../sso`); B3a covers it.
*   §B "Domain removal" has no route to hang on; B3b adds `DELETE .../domains/:domain_id`.
*   §B "Policy route" lists refusals without triggers; the table under "Security fields" gives them.
*   §B "Session cap" and §A.4: OIDC keys use the token's issuer while the configured issuer is only
    trimmed; B4 normalises both.

#### Review resolution (phase B)

Two fresh-context reviews of revision 1 (`.egm/phase-b-reviews.md`): every blocker and should-fix
above is applied. Contested or narrowed, with the reason:
*   **R-B0a "keep the row" on `409`:** dropped, not reworked: the cookie is cleared on every answer and
    the secret is in the other tab only, so a kept row is unreachable. The choice is made on the
    consumed row instead of a `peek`.
*   **B7 "cover Health sessions":** excluded instead, with the table test naming the path: Health
    sessions are never bound (A10), carry no org, and Health refresh never reads `refreshed_expiry`.
*   **B6 "`confirm_lockout` on the policy route":** no. It stays on the platform admin's console route
    only (QB11); an owner is refused rather than allowed to lock their own people out.
*   **B8 per-recipient retry:** not built; one claim row per `(org, certificate, threshold)`, a failed
    send releases it, and a partly sent set may repeat to some owners.
*   **QB list:** QB1 to QB4 and QB7 to QB10 remain recommended defaults (no founder answer yet).

### Verification Plan

*   **Build and lint:** `cargo build --workspace --all-targets`, `cargo fmt --all --check`,
    `cargo clippy --workspace --all-targets -- -D warnings`, `cargo audit`,
    `cd web && npm ci && npm run build && npm test`. One heavy job at a time on this Mac.
*   **Tests:** `cargo test --workspace`, then with `TREATO_TEST_DATABASE_URL` on a `treato_test_*`
    database and `TREATO_REQUIRE_DB=1`. SSO round trips use the in-process `test_support::Stub`
    OIDC provider first.
*   **Upgrade test:** migrations from `062` onward run on a copy of the deployed schema (parity plan,
    operations item), with seeded SSO members for the A6 copy.
*   **Real IdPs locally, one container at a time:** Keycloak (SAML and OIDC, signed requests,
    IdP-initiated, `amr`); authentik's SCIM provider; `scim2-cli`.
*   **On DEV with the founder's go (Q10):** Entra and Okta tenants.
*   **Screens** in the T3 preview pane against a local Treato ID on a `treato_test_*` database. No
    Playwright, no Chrome.

--------------------------------------------------------------------------------

## Appendix: Review resolution

### Round 1 (revision 1; design, zoom-out and readiness reviewers)

Section and commit references in Rounds 1 and 2 are to the revisions they resolved.

Source: `/Volumes/Seagate/Code/treato/.egm/enterprise-sso-scim/reviews.md`. "Fixed" points to the
section of this revision.

#### Blockers

| # | Finding | Resolution |
|---|---|---|
| B1 | Setup link or org admin takes over the owner and members through a hostile IdP | Fixed. B.1: every IdP identity change needs owner step-up approval and emails every owner. A.2 rule 5: every existing account proves itself once before the first link; privileged accounts need an existing factor. D.4 and T2 rewritten. |
| B2 | "Their own sign-in is the consent" captures outside accounts | Fixed. A.2 rule 2 and E.5 step 3: the domain gate comes before directory matching; "link later" cut; outside-domain directory users stay unlinked and get access only by invitation. |
| B3 | The design changed a session no client holds | Fixed. A.1: SSO ends in a handoff for the hosted session and resumes `/oauth/authorize`; the app session at `/token` receives `amr`, `sso_org_id` and the org cap through the code (A.3, B.3). SCIM revokes by `sso_org_id` and `org_id` (E.7). |
| B4 | `amr` never reaches a token from a code | Fixed. A.3 lists the oauth.rs, codes.rs, authorize.rs, token.rs, refresh.rs, oidc.rs, jwt.rs and discovery.rs changes, the vocabulary and the effect on other clients (commit A4). |
| B5 | No browser step for MFA after SSO | Fixed by cutting `mfa_after_sso`. Q3 and A.3: trust the IdP with `idp_mfa` (or an owner attestation); otherwise refuse. No hand-off to a second factor. |
| B6 | samael URL verification panics on attacker input | Fixed by deferring SLO. C states that no public route calls `UrlVerifier`. |

#### Majors

| Finding | Resolution |
|---|---|
| SSO mints codes outside `/authorize` (M1) | Fixed: A.1. |
| `sign_in` does three jobs; ACS refuses before a test (M2, R19) | Fixed: A.2 split; B.2 config by state row. |
| Trust-the-IdP breaks `/switch-org`; IdP `mfa` satisfies console (M3, R5) | Fixed: A.3 `idp_mfa` accepted only by `require_org_mfa` for the session's own SSO org; not in `SECOND_FACTOR_AMR`. |
| SAML MFA detection undefined (R21) | Fixed: A.3 (Entra `authnmethodsreferences`, `AuthnContextClassRef` list, new `VerifiedSamlIdentity` field). |
| Test result not tied to the draft (M4) | Fixed: B.1 version, `If-Match`, cleared on PUT, activate and approve name the tested version. |
| `login_hint` breaks signed requests; OIDC lacks it (R20) | Fixed: A.1 step 2 and C (appended after signing; `add_extra_param`). |
| `methods: ["sso"]` and native apps (R25) | Fixed: A.4 `supports: ["sso"]` opt-in. |
| Role provenance vs `set_member_roles` and `put_seat` (M5, R11) | Fixed: E.6 table, `granted_via`, `role_granted_via`, zero-role rule; commit E1. |
| Directory user in no mapped group falls through to JIT (M6, R12) | Fixed: A.2 rule 3, E.6: an active directory decides alone; no JIT. |
| Descendant-org seats not followed (M7) | Deferred: department mappings cut from v1 (E.6). |
| SCIM links unverified emails (M11) | Fixed: E.5 step 4 and step 5 (verified only, never relink). |
| Suspension model (M12, R13) | Fixed: E.7 source and `org_id` on `user_suspensions`, `suspended_source` on seats, admin wins, shared suspend function with `users.status` and `revoke_all_grants`, no backfill (with reason). |
| Per-IP limits and NAT (M8) | Fixed for SSO (A.6) and SCIM (E.2). `/identify` corrected to 20 a minute and kept, with a metric (Q8). |
| Bulk group PATCH in one transaction (M9) | Fixed: E.8 background recompute per user, diffed, one hook per user per run. |
| SP key ownership, `sp_next_private_key`, drafts, AAD (M10, R15-16) | Fixed by simplification: C, one sealed key per org in `saml_sp_keys`, no rotation, no next key; draft secrets re-sealed on activate (B.1). |
| SP-initiated SLO cannot redirect (M13, R18) | Deferred with SLO. |
| Step-up and privilege gaps (M14, R6, R8) | Fixed: SCIM token step-up (E.2); SSO removal owner or platform admin only (B.1); legacy configure routes keep callers working by writing the draft (B.1); `OrgPurpose` and the closed purpose list (Routes); merge semantics (B.2). |
| Cookie vs bearer on org routes (R7) | Partly rejected; see below. Routes section states the actual rule. |
| No `/admin` mirrors (zoom-out M6) | Applied: one route set, purpose by caller (B.2, Routes). |
| Plan order; Wave 2 repairs as entry (M15, zoom-out M11) | Fixed: order A, B, E, D, C; drafts and tests at the start of B; entry criteria in the header and plan. |
| No deprovisioning SLO or metrics; no errors table (M16) | Fixed: E.8 targets, metrics and `scim_request_errors`. |
| Org session length storage undefined; HRD cache undefined (R9, R10, zoom-out M4) | Fixed: B.3 stamp at creation and `switch-org`, one UPDATE on change; HRD cache removed. |
| Email OTP purpose binding (R17) | Fixed: D.2 (`purpose` stored and checked; commit A10). |
| Hook enum, tx-aware audit (R22) | Fixed: E.10 (`UNMAPPED_AUDIT_KEYS`, `record_event_in`). |
| Erasure and retention (R23) | Fixed: E.10. |
| `scim_v2` unverified (R24) | Fixed: E.9 spike as commit E0, with the fallback parser named. |
| Zoom-out cuts (SLO, encryption, rotation, `mfa_after_sso`, departments, token expiry, ETag, `initiate_login_uri`, HRD cache, mirrors) | Applied. One deviation: IdP-initiated sign-in lands on the account page rather than the hosted page with `login_hint` in the URL, because that would put the email in a URL (nit). |
| Missing for parity (zoom-out M12) | Applied: B.1 certificate-expiry emails; E.11 directory view; Q6 Google Workspace gap for founder acknowledgement; audit-log stream left open, moved to Wave 4 item 4. |

#### Nits

| Nit | Resolution |
|---|---|
| Mapping uniqueness with NULLs | Two partial unique indexes (M-C). |
| Missing indexes | `idx_scim_group_members_user`, `uq_scim_group_external` (M-C). |
| `group_key` on `displayName` | `externalId`, else our id (E.6). |
| IDNA only in HRD | Shared `normalize_domain` (A.4, commit A2). |
| SP metadata advertising AES-192/256 | No encryption advertised (C). |
| `login_hint` in a URL leaks email | `initiate_login_uri` cut; no email in URLs (A.1). |
| Wrong codes revoke a link | Lock for an hour instead; email after commit (D.1, D.2). |
| Stored `default_role` owner or admin | Read as `member`, warned, new ones refused (B.2). |
| `AuditActor.name` holds an email | Never (D.5). |
| `treato-sso` via `register_default_clients` | Moot: the client is no longer needed (A.1). |
| RSA keygen on async threads | `spawn_blocking` (C). |
| `/setup` page vs API collision | Page `/org-setup`, API `/setup/*` (D.1). |
| DB-gated tests skip silently | Commit A0. |
| Web commits without a failing test | Commit A1 adds Vitest; each web commit names a test. |
| DPDP notice for managed accounts | Q9. |
| `SignInMethod` lacks `Passkey` | A.5, commit A10. |

#### Review items rejected

*   **"Org routes accept the browser cookie only" (readiness 7).** Rejected as stated. Org routes
    sit in `protected_routes` behind `auth_middleware`, which takes a bearer token and falls back to
    the cookie only without an `Authorization` header (`middleware.rs`). The claim comes from the
    test harness comment, and the harness converts bearer requests on `/organizations*` into cookie
    requests (`test_support.rs` 366-395). What is true and now stated: platform-admin power needs
    the cookie, and the bearer path needs its own tests.
*   **"At minimum Owner and Admin seats, platform roles and accounts with other credentials" need
    proof (Blocker 1).** Not rejected, widened: every existing account proves itself once, and the
    listed classes need an existing factor rather than an email code. Narrower scope would still
    let a hostile IdP link email-code-only patient accounts.

--------------------------------------------------------------------------------

### Round 2 (revision 2; design reviewer)

Kept as written for revision 3. Superseded by Round 3 where they differ: the phone-code proof of
R2-B2 is removed, the verbatim-`amr` builder of R2-M2 is dropped, and the Health exception of
R2-M1 is removed. Section and commit references below are to revision 3.

#### Blockers

| # | Finding | Resolution |
|---|---|---|
| R2-B1 | Links are not bound to an IdP; a new IdP inherits every link | Fixed. A.2 "Links": `sso_links (org, idp_key, subject, user_id)`; lookups by IdP key. B.1: links stop on a key change; owner carry-over is a separate passkey or TOTP action; the approval email counts Owner, Admin and other links. Existing `sso_identity` values migrate as `migrated` (Data model). Commits A5, B4. |
| R2-B2 | The hospital mailbox can satisfy the proof | Fixed. A.2 proof table: passkey, TOTP, or a code to a phone verified before the pending link; never a password; an email code only for accounts with no phone, factor or privilege. Factors enrolled after the key's approval through an email channel do not count (A9). Approval purposes accept passkey or TOTP only (B.1). Email-only residual stated in A.2. |
| R2-B3 | SCIM-created accounts can never sign in by SSO; match key undefined | Fixed. E.5 match key (normalised work email on a verified domain). A.2 rule 5: accounts created by this directory link without proof and get the email verified. CUJ 6a. Commit E4. |
| R2-B4 | The directory can suspend or lock out the owner; a setup link can switch it on | Fixed. E.6: owners and `owner_id` are exempt from SCIM and `sync_idp_roles` and from A.2 rule 4 (founder 2 Nov 2026: owners only, as Slack/Okta; manual Admin seats were exempt in the first design and are not now). A new directory is `observing`; authority is a separate owner action with a dry run and passkey or TOTP step-up; setup links cannot do it. Commit E5. |

#### Majors

| # | Finding | Resolution |
|---|---|---|
| R2-M1 | Health: SSO reaches it; `exchange_health_code` misses `sso_org_id` and the cap | Fixed. A.1 step 6: Health refuses SSO-only sessions unless a Treato passkey or TOTP proof is in the hosted session; never `strong`; `exchange_health_code` stamps `sso_org_id` and the cap. Commit A8. |
| R2-M2 | Token builders invent MFA | Fixed. A.3: `create_access_token_verbatim_amr` for SSO, no `acr`; required tests for `console_power` and another org's MFA rule. Commit A7. |
| R2-M3 | IdP-initiated can mint a code into a stale tab or replace the browser session | Fixed. A.1: `flow_id` binding, `initiated` from `/sso/handoff`, "Continue as" click for `idp`. Commit A12. |
| R2-M4 | Approval misses trust-bearing fields; refreshes write live | Fixed. B.1: every field is approval-class except turning `sign_requests` on (endpoints, `jwks_uri`, mappings, IdP-initiated settings, `mfa_context_classes`, `idp_enforces_mfa`); refreshes write the draft; diff on approval. Commits B1, B3. |
| R2-M5 | The link on `organization_members` is the same thing as a seat | Fixed. `sso_links` is separate; a link implies no seat (Terms, A.2, E.5). |
| R2-M6 | Proof attempts limited per pending link and IP, not per account | Fixed. A.2: counted per account through `reauth::count_proof_attempt` and the sign-in lockout; holder alerted on every attempt. Commit A11. |
| R2-M7 | Lookup ignores the credentials table; duplicate managed accounts | Fixed. A.2 rule 5 and E.5 step 3: lookup through `user_credentials` by verified email credential; any credential holding the address blocks creation (`conflict`). Commits A5, E3. |
| R2-M8 | Rate-limit denial of service | Fixed. A.6: the per-org cap counts anonymous starts only, tests exempt, pending-state cap with alert; E.2: per-IP failed-auth limiter before the database read and a negative cache. Residual stated. Commits A15, E2. |

#### Nits

| Nit | Resolution |
|---|---|
| Email OTP per-address pointer not keyed by purpose | Keyed by purpose and address; per-purpose templates (D.2, commit A10). |
| Existing unverified accounts get no path back | A.2 rule 5: "Send verification email" from the refusal screen, then sign in again. |
| Define "owner" once | Terms. |
| `/identify` status for SSO domains | `status: "sso"` for every address when the caller sends `supports` (A.4). |
| `NeedsProof{allowed}` and passkey options leak factors | Fixed menu, empty allow list, one error for every wrong or unavailable method (A.2). |
| Handoff cookie before commit; hosted session `client_id` none | A.1 step 3. |
| How the live connection is re-tested | `POST .../sso/live/test` (B.1). |
| Who activates an IT contact's draft when the identity is unchanged | Moot: every change needs an owner's approval (B.1). |

#### Round 2 items rejected

None rejected. Two are applied with a stated limit:

*   **R2-B2.** A factor's age alone cannot separate an owner's real passkey from one the hospital
    enrolled after an email-code sign-in, so the rule is "before the IdP key's first approval, or
    enrolled in a sign-in with no email channel". Factors enrolled before this change have no
    record of how they were enrolled; those count only if they predate the key's approval.
*   **R2-M8.** "Apply the cap only to unauthenticated starts" is read as: anonymous starts are capped
    per org, starts from an owner, console or portal session are not. A distributed attacker can
    still slow anonymous starts for one org; stated as a residual with an alert.

--------------------------------------------------------------------------------

### Round 3 (revision 3; readiness and design reviewers)

Founder-delegated decisions applied: proofs are anchored passkey or anchored TOTP; no phone proof
(Q12 closed); email code for non-privileged accounts without passkey or TOTP; enrolment-only token
for stranded phone-code users; factor-enrolment step-up as an entry criterion; owner break-glass;
SSO-bound sessions with the D12 hand-off; Health refuses SSO outright; domains approval-class;
alerts through `HookEvent::SecurityAlert` and non-org email.

#### Readiness, phase A blockers

| # | Finding | Resolution |
|---|---|---|
| RA-1 | Proof decision missing; phone references; undefined terms | §A.11: method table, "privileged" in Terms, backup codes never, fixed menu always shows three options, `/sso/link/email-code` always `202` and sends only when eligible. All phone-proof references removed; Q12 closed. Commit A13. |
| RA-2 | Refusals cannot reach the user | §A.0: `ApiError::coded`, callbacks `303 /sign-in/sso#e=<code>`, code list, `ssoErrors.ts`. Commit A2. |
| RA-3 | Credential lookup misses legacy accounts; one-row lookup | §A.4: `find_accounts_by_email` over credentials and `users.email`, many rows, ambiguity refuses. Commit A3. |
| RA-4 | IdP key format and copy undefined | §A.4: exact key strings, subject extraction, OIDC prefix filter, `|` refusal, `ON CONFLICT DO NOTHING`, skip counts, upgrade test. Commit A6. |

#### Readiness, phase A majors

| Finding | Resolution |
|---|---|
| A.3 premise stale (`SECOND_FACTOR_AMR` gone; verbatim builder exists) | §A.2, §A.7: no new builder; `_and_assurance` is used; `sso` and `idp_mfa` have no class; `require_org_mfa` takes `sso_org_id`; test expects `["password","totp","mfa"]`. |
| A4 file list incomplete | §A.2: refresh grant, `Session` fields and `create`, all seven code constructors, ID token `auth_time`, `keys.rs` (tests only), discovery. |
| A6 gaps (hosted client gate, `start_mode`, route, tests, stub, concurrency) | §A.1, §A.16, commit A7 and A9: `HOSTED_SSO_CLIENT_ID` removed, `start_mode` rule, `App.tsx`, rewritten tests, `Stub` first, concurrent-consume test. |
| "One transaction" commit | §A.3: named `_in` variants, commit A3. |
| A11 pending row and passkey proof | §A.11: pending row has `amr`, `initiated`, `flow_id`, identity; rule 5 runs after proof; discoverable passkeys with user-handle check, non-discoverable ones use TOTP; `verify_totp` errors map to `invalid_proof`; Knock gap stated (D12 via `HookEvent`); per-IP 20 per 10 min; tests in A13. |
| A9 provenance source | §A.9: enrolling session's `amr`, `sso_org_id` and `auth_factor_ref`; NULL TOTP date means "before migration"; no reliance on `password_changed_at`. |
| A10 callers and templates | §A.10 table of the 12 call sites; templates in `email_otp.rs`. |
| A8 Health exception | Moot: Health refuses SSO with no exception (§A.8). |
| A13/A15 depend on B | §A.14, §A.15: phase A uses "`sso_config` present"; B narrows it; test-start exemption moves to B; counter store is Dragonfly via `RateLimiter::named`. A.4/A.5 conflict resolved: without `supports`, `/identify` is unchanged and passkeys are refused after the assertion. |
| A2 `normalize_domain` exists | Reused from `domain_verification.rs` 390; no move. |
| Erasure | `sso_links`, `sso_link_pending`, `sso_handoffs` join `ERASED_TABLES` (commit A6, A7, A13). |
| Plan structure | Migration per commit (data model table); rule 4 in A5/A6; A1 adds only passing tests; no builder dependency remains. |
| Nits | Line references re-based on `8a4ad81` and `process_linked_sso_login` named; last migration 062; `#[serde(default)]` on `OrganizationSettings` (A4); `amr_values_supported` (A4); typed `set_login_hint`; no app calls `/sso/:slug/login` (checked); upgrade test; `test_url` helper (A0). |

#### Readiness, phases B, E, D, C

All resolved at design level in phase sections B to C; each phase starts with a readiness addendum
(route bodies, SQL). Specific: `spend_proof` no-op and method enforcement at issue (B); legacy `PUT`
step-up ships with its web dialog (B5); carry-over and key-change detection (B4); all session
creation sites for the cap (B7); job host and C1 dependency (B8); actor-neutral cores (B, used by D);
directory creation route, `paused`, `LinkWithoutProof` predicate, worker, `sync_idp_roles` guard,
provenance through legacy mirroring, `_in` suspension functions, `record_event_in`, `SCIM_ENABLED`,
`legal_basis`, fallback types (E); M-D SQL, local-http cookie, `failed_codes` reset, concurrency
test (D); lazy SP key bootstrap, `from_config` signature, `want_authn_requests_signed`, M-E SQL,
in-process signature test (C).

#### Design blockers

| # | Finding | Resolution |
|---|---|---|
| RD-B1 | Anyone with a session enrols a factor, so "passkey or TOTP" proves nothing | Factor-enrolment step-up is an entry criterion; §A.9 anchoring with the reviewer's rules (before enterprise start, via an anchored factor, via phone-code sign-in, via the enrolment token; never in `sso`, `email_otp`, `magic_link`, `fed` sessions); approval and link proofs accept only anchored factors; Health refuses SSO; pending approvals show in product (B). |
| RD-B2 | SSO sessions not bound to their org | §A.6: one-org claims, no global roles, `/switch-org` refused without anchored step-up, `treato.sso_org`, D12 backendgo check (Q7). Commit A8. |
| RD-B3 | Phone proof still present; dropping it strands staff | Phone proof removed; "factor" defined for the email-code rule (passkey or TOTP; phone does not bar); enrolment-only token (§A.13); B5 refuses enforcement while any Owner is stranded and counts stranded accounts. |

#### Design majors

| # | Finding | Resolution |
|---|---|---|
| RD-M1 | IdP admin locks the owner out | Owner break-glass (§A.12, founder-visible); B5 refuses enforce or `mfa_required` without `idp_mfa` or attestation, and without a live link for the caller. |
| RD-M2 | Domain verification unapproved | Adding a domain is approval-class; a new domain governs only after approval and is enforced only after opt-in (B). |
| RD-M3 | Credential-only lookup misses legacy accounts | §A.4 two-source lookup; every account this design creates writes a credential; a full backfill is a future improvement. |
| RD-M4 | Migrated OIDC links never match; SAML subject derivation | §A.4 prefix strip and issuer filter; derivation is part of the key, so a change is a key change. |
| RD-M5 | Alerts have no channel | `HookEvent::SecurityAlert` for backendgo to push via Knock (D12); email to non-org addresses; gap stated (T12). |
| RD-M6 | Proof counting can lock any account | Separate link-proof counter; sign-in lockout untouched; per-org pause with owner banner (§A.11). |
| RD-M7 | Links outlive the relationship | §A.5 and commit A18: holder lists and removes links; org-domain email change deletes them. |
| RD-M8 | Directory linking gaps | Phase E: a link sets `scim_users.user_id` and `link_state` and queues a recompute; managed accounts link without proof under any approved key. |
| RD-M9 | SCIM can lock a patient out of Health | Q1 rule: account suspension also needs no phone credential and no Health session or consent. |
| Nits | Passkey residency and `verify_discoverable`; `complete_step_up` method check; `require_org_mfa` session; `amr::class_of` test; primary owner wording; stale refs; unknown-address methods; Health not routed; B.3 cap scope; B.2 contradictions and who sets which flags; owner test budget; rule 4 for unlinked only; platform admins on enforced domains | All applied: §A.11, B, §A.6, Terms, §A.14 (all email methods offered), §A.8, B (cap scope, flags, budget, admin warning), E (rule 4). |

#### Round 3 items rejected

*   **"A `create_access_token_verbatim_amr` builder" (revision 3).** Dropped, not rejected: the
    readiness review showed `create_access_token_with_rbac_for_session_and_assurance` is already
    verbatim.
*   **Readiness R-A8 (the Health exception's proof purpose).** Not needed: the founder decided Health
    refuses SSO with no exception.
*   **Credential backfill in A6 (design RD-M3 option).** The two-source lookup was chosen instead; a
    backfill touches every account and belongs in its own reviewed change. Listed under Future
    Improvements.

--------------------------------------------------------------------------------

### Round 4 (revision 4; design and readiness reviewers)

#### Blockers

| # | Finding | Resolution |
|---|---|---|
| D-B1 / R-B1 | Minters drop the binding (`/refresh`, token exchange, device grant, consent and `generate_auth_code`, same-org switch, `authorize_with_token` without a session; Health path) | §A.5: one claim builder that takes the session; middleware binding; a table of every minter with its rule and test; `authorize_with_token` needs a `sid` and a live session; Health checks `session.sso_org_id` (§A.8); `use = "authorize"` handoffs carry no refresh token (§A.1). Commit A7, A8, A10. |
| D-B2 / R-B1 | Org routes ignore the binding | §A.5 guard rows for `access_for`, `require_member`, `require_manage`, `require_org_admin`, `require_domain_admin`; `list_user_organizations` filtered. Commit A7. |
| D-B3 | Credentials added from an SSO session work outside it | §A.5: bound sessions cannot enrol factors, change password, attach phones, change email or recovery contacts, delete, merge, or approve devices unless widened; `passkey_login` refuses passkeys enrolled in a bound session; Health passkey governance in §A.8. |
| D-B4 | Phone anchoring gamed through the mailbox | §A.9: phone provenance (`attached_amr`, `attached_sso_org_id`, `attached_proof`), `auth_factor_ref` names the phone; a phone anchors only if verified before enterprise start or attached in an anchored session with a non-email proof; `enroll_token` only for an anchoring phone (§A.13); T4 corrected. |
| D-B5 | The owner can still be locked out | §A.12: break-glass covers `owner_id` or an Owner seat, with an anchored passkey or password plus anchored TOTP; "stranded owner" ignores links (Terms, A15, B5). |
| R-B2 | `decide` lost today's refusals and JIT | §A.3 rules 5 and 6 keep inactive-account, suspended-seat, no-seat refusals with public codes, and JIT with the default role (after proof for existing accounts); tokens with no seat carry no tenants. |
| R-B3 | A5 depends forward on A6, A7 and `managed_by_org_id` | §A.3 interim shape for A5; `managed_by_org_id` moves to the phase A migration of A6. |

#### Design majors

| # | Finding | Resolution |
|---|---|---|
| D-M1 | Enrolment token does not fit `resolve_enrollment_token`; no `Claims` | §A.13: separate `sso_enroll:` resolver, `EnrolmentScope`, `Option<Extension<Claims>>`, first factor recorded, `phone.rs` listed. |
| D-M2 | Proof cookie 60 s | 600 s; verify sets a fresh 60 s handoff cookie (§A.11). |
| D-M3 | Privileged leaves out `owner_id` | Terms; A15; B5. |
| D-M4 | `ADMIN_MFA_REQUIRED=false` gives SSO sessions console power | §A.5 row; tested with the flag off. |
| D-M5 | Linked accounts without a seat | Chosen: default-role seat after proof when `auto_provision_users` is on (never owner or admin, audited); `sso_not_member` when off; suspended refusals kept (§A.3). |
| D-M6 | Reassigned NameIDs | §A.4: `name_id_format` stored; email or unspecified formats need the asserted email to equal a verified email, else proof; immutable id recommended; missing id attribute refuses. |
| D-M7 | TOTP brute force over a year | 20 failures per 30 days, then the holder re-allows from an unbound session; owners see the count (§A.11). |
| D-M8 | Migrated links and Q13 backfill trust old history | Migrated links only for non-privileged accounts; enterprise start = `created_at` for existing SSO orgs (§A.4, §A.9); Q13 now only sizes the launch gate. |
| D-M9 | Org admins set enforce SSO through the legacy `PUT` | §A.15 (commit A15): owner-only fields, stranded-owner guard; §A.12 ships only with it. |
| D-M10 | T5 assumption about backendgo unchecked | Launch gate `ENTERPRISE_SSO_ENABLED` (§A), off in production until backendgo confirms (Q7). |
| Nits | `deleted_at`; `health_passkey.rs`; `health_otp` amr; LDAP; passkey with password fallback; Entra v2 `amr`; `sso_link_factor_required` leak; `email_domain` mismatch; links after domain removal | `status`; A11; A11; `SignInMethod::Ldap` (A16); passkeys allowed when the fallback is on (§A.12); wizard note (§A.6); code removed, help text always shown (§A.11); A5; B (domain removal deletes links). |

#### Readiness majors

| # | Finding | Resolution |
|---|---|---|
| R-M1 | A2 code mapping, unknown slug, JSON tests | §A.0 table and `public_sso_code`; unknown slug `303`; tests in the A2 checklist. |
| R-M2 | Duplicate session assurance; `/refresh` drops `amr`; overlapping code fields; pinned columns | §A.2: the 060 columns are the one source; `SessionAssurance` replaces `BrowserAssurance`; code fields derived for old readers; `POST /refresh` keeps `amr`; checklist A4. |
| R-M3 | A0 helpers and CI | Checklist A0: pure function, shared storage helper, `ci.yml`. |
| R-M4 | Handoff cannot return a refresh token from a hash | Rotation at consume (`rotate_refresh_in`); 60 s TTL; `flow_id` and `login_hint` validation (§A.1); files in checklist A8. |
| R-M5 | `RESTRICT` breaks test cleanup; tests seeding `sso_identity`; NameID fallback; handoffs in erasure | CASCADE; tests in checklist A6; fallback removed; `sso_handoffs` dropped from erasure (sessions cascade). |
| R-M6 | Missing fields; rule 5 timing; `console_power` flag | Rule 5 is a no-op until A8 and reads phase B's attestation as false (§A.3); console row in §A.5. |
| R-M7 | No account-proof spend helper; method not recorded | `spend_account_proof`, method and anchoring checked in `complete_step_up`, `clear_sso_binding_in` (§A.5, §A.11). |
| R-M8 | Cookie TTL, banner, payload, files, concurrency | §A.11 and checklist A13. |
| R-M9 | Enrolment requests lack `Claims`; second passkey insert; literals and pinned columns; migration time | §A.13; checklist A11; `installed_on`; strict `<` (§A.9 rule 2). |
| R-M10 | Email OTP callers | §A.10 corrected to the five real callers; `/email/otp/verify`; `send_code`. |
| R-M11 | Lookup SQL | §A.4: `status`, index, `AccountMatch` with sources. |
| R-M12 | Enrolment token storage and middleware | §A.13: `temp_data`, `middleware.rs`, concurrency test. |
| R-M13 | Other email-removal paths | §A.17 and checklist A19. |
| R-M14 | "Continue as" data and "Open <app>" | §A.1 step 4 and 6; commit A9. |
| R-M15 | Pending cap | §A.16: Dragonfly bucket counter, `sso_busy`, metric, platform email. |
| R-M16 | Audit keys and hook mapping | "Audit keys added in phase A" (§A); payload in §A.11. |
| R-M17 | A1 tooling | Checklist A1. |
| Nits | Numbering; `AdminRateLimiter::named`; coded body shape; `login_hint` in query; identify channels; `SELECT *`; UV on passkey proof; `acr` readers | Sections are `§A.n`, commits `An`; `AdminRateLimiter::named`; all new routes coded, `410 proof_pending_expired`; `POST /sso/:slug/start` body; `otp_channels: []`, `default_channel: "email"`; explicit columns; UV required; A4 commit lists and fixes readers. |

#### Round 4 items rejected

None. Two choices were made where the reviews offered options:

*   **Linked accounts without a seat (D-M5):** the default-role seat after proof was chosen over
    refusing before the proof, because it keeps today's JIT behaviour for orgs that rely on it, and
    the seat is never owner or admin.
*   **Q13 (D-M8):** "set enterprise start to `created_at`" was chosen over "fail the migration when
    the count is non-zero", so the migration needs no live data.

--------------------------------------------------------------------------------

### Round 5 (revision 5; targeted review of §A.5 and A7)

| # | Finding | Resolution |
|---|---|---|
| R5-B1 | Org routes check membership inline and bypass the named guards (`update_organization`, `archive_organization`, `remove_sso`, `add_member`, `update_member_role`, `remove_member`, `leave`, `transfer`) | §A.5 part 2: deny by default in `finish_authenticated`; a foreign `:org_id` is refused before any handler; in org O only the listed reads and people-management routes are allowed; each named handler has a row and a test; `POST /organizations` and invitation accept refused; router-walk test. Commit A7. |
| R5-B2 | Bound sessions add identifiers or link identities (`POST /credentials`, `POST /social/link`, `mode=link` starts) | Unlisted, so refused, with named rows and tests; `require_user_subject` reads the binding and refuses for link starts and device approval. Commit A7. |
| R5-M1 | Phone provenance writers miss `add_credential` and verify-on-sign-in | §A.9: column default NULL; `legacy` only for rows existing at migration; NULL, `none` and `email` never anchor; `add_credential` writes `none` with the session's `amr` and `sso_org_id`; verify-on-sign-in never changes `attached_*`. Checklist A11. |
| R5-M2 | Account routes not tied to an org (`/sessions/revoke-all`, consent withdraw, `/account/export`, rights requests, `/apps/:client_id` revoke, invitation accept) | Unlisted, so refused; each named in the §A.5 table with a test. Commit A7. |
| R5-M3 | The hospital mailbox reaches Health by email code | §A.8: Health email-channel sign-in refused for addresses on a verified domain of an org with a live connection (`403 health_use_phone`), at send and verify, per the founder's 28 Oct rule; T5 updated. Commit A10. |
| R5-M4 | Old sessions stay unbound; rollback unbinds | §A.1 deploy step: A8's migration revokes `treato-sso` sessions and every session of users with `last_sso_login`; rollback revokes `sso_org_id IS NOT NULL` sessions before redeploying; `device.rs` 622-730 and `authorize_with_token` read the binding themselves (§A.5 part 2). Commit A8. |

No Round 5 item was rejected. The old-session revocation is broader than strictly needed (it
cannot tell old SSO app sessions from others), which is the safe side.

--------------------------------------------------------------------------------

### Round 6 (revision 6; targeted): ready with listed fixes

| # | Finding | Resolution |
|---|---|---|
| R6-B1 | The org-O people-management row lets a bound session create unbound Owners and Admins | §A.5 "People limits": bound sessions cannot invite, resend, grant, add or promote with owner, admin or a role with `org:members:write` or `org:settings:write`, and cannot write to an Owner or Admin seat or `owner_id`; one named row and test per handler. The everyone-wide fixes (owner by invitation, co-owner removal) are an entry criterion of A7. |
| R6-M1 | Allowed reads expose the patient side | Bound views (`AllowBoundView`): redacted profile; sessions read and revoke limited to `sso_org_id = O` (others `404`); links for O only; a test each. |
| R6-M2 | `require_user_subject` wording breaks SSO's own resume | It returns `(User, SessionBinding)` and needs a `sid`; link starts and device approval refuse; `authorize_with_token` copies the binding and refuses Health; impersonation uses an explicit no-session variant. Checklist A7. |
| R6-M3 | Clinical and billing step-ups lost for SSO staff; managed accounts can never widen | §A.5 part 4: org-scoped purposes allowed with `sso_org_id` on the proof, by anchored factor or fresh IdP re-authentication; person-scoped purposes refused; backendgo proof check added to Q7 and the launch gate. **IdP re-auth is built in phase A as commit A13a** (right after A13): samael already exposes `force_authn` and `authn_instant`, and `openidconnect` supports `prompt` and `max_age`, so it needs no new mechanism, only a state purpose, a freshness check and a claim route. Widening stays anchored-factor only. |
| R6-M4 | Allow-list misses SSO return routes | `GET /organizations` (filtered to O), `GET /account/legal/pending`, and `POST /account/consents` for the terms purpose only are allowed, with tests. |
| R6-M5 | The cookie path does not carry the binding; the router cannot be walked | `resolve_browser_session` returns `sso_org_id`; both paths and `admin_middleware` insert `SessionBinding`; a declared route-policy table in `route_policy.rs`, read by `routes.rs` through a recording builder (boot fails on a mismatch) and by the equality test; tests with a bound cookie. |

No Round 6 item was rejected.

--------------------------------------------------------------------------------

<!-- Provenance: Indicates initial structural drafting via EGM. -->

*Drafted with EGM*
