# Directory sync with SCIM 2.0 (enterprise SSO phase E)

An organization's identity provider (Microsoft Entra ID, Okta, authentik) sends its people and groups to Treato ID over
SCIM 2.0 (RFC 7643, 7644). Design: `docs/designs/enterprise-sso-scim-phase-e.md` (rev 2, approved for build 31 Oct
2026). This file is what was built, how to run it, and which test covers which promise.

**Status.** Built and tested in process and against `scim2-cli`. **Not live-tested against Entra or Okta**: the
recorded flows below come from their published documentation, not from traffic (Q10). `SCIM_ENABLED` is unset on DEV and
production; with it off, `/scim/v2/*` answers a SCIM-shaped `404`, the management routes answer `409 scim_unavailable`,
the worker idles and no sign-in, seat or policy reads the directory.

## Flag and environment

| Variable | Default | Meaning |
|---|---|---|
| `SCIM_ENABLED` | `false` | The launch gate (QE1). It goes when one live Entra or Okta pass, Q7 (backendgo hand-offs) and Q9 (the lawyer's DPDP basis for managed accounts) are closed. Do not set it on DEV until the whole authority batch is deployed. |
| `DRAGONFLY_URL` | existing | The failed-attempt limiter counts in the cache and **fails closed**: with no cache every SCIM request is `503`. |
| `PLATFORM_ALERT_EMAIL` | existing | Failed-recompute alerts go to the owners; this one is for operators. |

No other setting. Migrations 092 (tables), 093 (provenance), 094 (retention) and 098 (queue every live person of an authoritative directory once, after the exemption narrowed to owners) at build time; renumber on rebase.

## What exists

| Part | Where |
|---|---|
| SCIM routes `/scim/v2/:directory_id/*` (class `RouteClass::Scim`, no session or JWT works) | `crates/api/src/scim/` (`middleware`, `discovery`, `users`, `groups`, `patch`, `filter_sql`, `matching`, `resource`, `errors`) |
| Failed-attempt limiter | `handlers/scim_limits.rs` |
| Owner routes under `/organizations/:org_id/directory` | `handlers/scim_admin.rs` (directory, tokens, summary, users, groups), `scim_authority.rs` (dry run, state), `scim_mappings.rs` |
| Deactivation | `handlers/scim_deactivate.rs`; the recompute worker `crates/api/src/scim_worker.rs` |
| Store | `crates/storage/src/scim.rs`; erasure and retention in `erasure.rs`, `retention.rs` |
| Web | the Directory sync card, `web/src/components/dashboard/DirectorySyncCard.tsx` (read, set up, tokens) |

## Setting up an IdP

1. An owner creates the directory (`POST /organizations/:org_id/directory`, anchored `scim_manage` proof) and a token
   (`POST .../directory/tokens`, the same proof). The token is `tscim_` and 43 characters, **shown once**; only its SHA-256
   is stored. A directory holds two live tokens at most, so a secret can be rotated without a gap.
2. **Entra ID**: Enterprise application, Provisioning, Automatic. Tenant URL `https://<issuer>/scim/v2/<directory id>`,
   secret token the `tscim_...` value. Map `userName` from the UPN or mail, `externalId` from the object id, the work email
   from `mail`, `active` from the account-enabled state. "Test connection" looks up a random GUID and expects an empty `200`.
3. **Okta**: SCIM 2.0 app with HTTP header authentication; the base URL is the same, the unique identifier is `userName`.
   The header value Okta sends is the string you paste, so paste `Bearer tscim_...`. (Okta's page was not read; confirm in
   the live pass.)
4. **authentik**: a SCIM provider, base URL ending `/v2`, static token. Its default user mapping sends `emails` as one entry
   typed `other` with `primary: true`; that works as it is (see the address rule below). A copy of the mapping with `"type":
   "work"` is not needed.
5. Google Workspace has no SCIM push to a custom service provider (Q6): Google is SSO-only here.

## What a person becomes (design section E.5)

**Which address** (3 Nov 2026; IdPs type their addresses differently). From the `emails` list, in this order:

1. the entry typed `work` (Okta, Entra);
2. else the entry with `primary: true` (authentik sends `other` + `primary`); two primaries are ambiguous;
3. else the only entry, when the list has exactly one;
4. else **none**: several addresses that are neither `work` nor `primary` are never guessed between.

The entry that decides is the one used even when its address is unusable (no fallback past it). In case 4 the person is
`unlinked` and the audit row of the write (`Directory.User.Created` or `.Updated`) carries `metadata.email: "ambiguous_email"`,
so the reason is in the log (no address in it). Every address stays in the stored document; only the chosen one is matched
and stored as `work_email`. Fix an ambiguous person at the IdP by marking one address `primary` or typing it `work`.

The address chosen is matched against the organization's **approved** domains:

| Address | Result |
|---|---|
| none, or outside the approved domains | `unlinked`: no seat, no account |
| an account this organization already manages | held (`created`, or `linked` with an SSO link) |
| one account that holds it **verified** (`users.email` or any verified email credential) and already has an SSO link in this organization | `linked`: that link was the proof; a link in another organization counts for nothing |
| one other account that holds it **verified** | `pending_link`: nothing is linked; the person proves the account at their first SSO sign-in |
| one account that holds it unverified, or several | `conflict` |
| none, directory `authoritative` | a managed account (unverified email credential) is created: `created` |
| none, directory `observing` | `pending_create`: nothing is created until the switch |

A phone number never matches. SCIM never edits the credentials of an account it did not create, and a `PUT` or `PATCH`
never moves a held person to another account or unlinks them. A `created` person whose address the IdP then vouches for at
a sign-in is linked **without a proof** (`LinkWithoutProof`): the address and its credential are verified in the same
transaction.

The recompute worker matches a `pending_link` person again when it next handles them (the switch queues everyone), so a link made since by a path that does not settle directory rows still ends up `linked`.

## States

`observing` (the default): people and groups are stored and shown; nothing changes for anyone. `authoritative`: the
directory decides who has a seat (below). `paused`: every SCIM request is `503` with `Retry-After`; rows wait.

- **Dry run** (`POST .../directory/dry-run`, an owner): what a switch would do; it changes nothing but its stamp. It counts
  people who hold an account **and** people who hold none yet (`pending_create`, stored while the directory observed; the
  recompute worker creates their account at the switch, in a mapped group or not): `would_create_account` is every live
  `pending_create` person whose address no account holds now (one that does is matched again and creates nothing, so is not
  counted); `would_create_seat` adds to the holders without a seat those of them the seat rule wants (active, and in a mapped group
  under `mapped_groups`; active under `all`); `would_suspend` and `exempt` are as before. (Before 3 Nov 2026 it counted
  holders only and said 0 for a first switch.) A person the directory does not want still gets an account, and no seat.
- **Switch** (`PUT .../directory/state`): an owner with an anchored `scim_authority` proof. Refused until a dry run in the last
  24 hours (`dry_run_required`; a mapping or seat rule change restarts it), `mapped_groups` has a mapping (`no_mappings`),
  `auto_provision_users` is off (`auto_provision_enabled`) and no auto-join domain is set (`jit_enabled`). It queues every
  live directory person. Organizations default to `auto_provision_users: true`, so most owners meet
  `auto_provision_enabled` first: turn it off in the sign-in policy.
- **Seat rule change while authoritative** (`PUT .../directory/state {seat_rule}`, the same anchored proof): meets the switch's
  guards (`no_mappings`, `auto_provision_enabled`, `jit_enabled`) and queues every live person. It has no dry-run
  precondition: a dry run is computed under the current rule, so it cannot cover the new one. A **resume** to `authoritative`
  meets the same guards.
- **Pause**: an owner, no step-up; any other caller who holds administrative power (a manual or a directory-granted `admin`
  row, or a custom role with an administrative scope) gets `403 directory_admin_cannot_pause` (they could otherwise freeze
  their own offboarding, now that the directory may deactivate every administrator); anybody else gets `403 owner_required`.
  **Resume**: an owner, no step-up, to the state it had.
- **`409 no_owner`** (3 Nov 2026): the switch, a resume to `authoritative` and a seat-rule change while authoritative are
  refused unless somebody who is exempt (below) holds an active seat, so the directory can never deactivate everyone.
- Seat rule: `mapped_groups` (a seat only for people in a mapped group; the default) or `all`.

While authoritative: a person the directory does not list cannot sign in (`sso_not_provisioned`), a deactivated one gets
`sso_deprovisioned`, no sign-in makes a seat, turning `auto_provision_users` on or setting auto-join is `409
directory_authoritative`, and `apply_jit_membership` joins nobody.

**Exempt** from the directory, always: the organization's `owner_id` and anyone holding an `owner` role row. Nobody else is
(founder, 2 Nov 2026: "owners only, as Slack and Okta"): a manual `admin` row, a directory-granted one and a custom role with
an administrative scope all follow the directory, so it can deactivate and suspend every administrator. One predicate decides
(`owner_id` or an `owner` role row, read from the role rows; the legacy `role` text is not a source), for the directory, for
`require_owner` and for the dry run. It is read on the deactivating transaction after the organization row is locked, so an
ownership transfer in flight is waited for.

**When somebody stops being an owner** (3 Nov 2026) the worker looks at them again, from one place: migration 099 puts a
trigger on the two places the exemption is stored (an `owner` role row deleted, `organizations.owner_id` changed), so every
writer is covered (the console's member-roles editor, the SSO console's role change, a backendgo seat write, a transfer of
ownership, an operator's statement). It queues the account's directory person in every authoritative directory of the
organization in the same transaction (`scim_enqueue_account`: the live person, else the latest soft-deleted one; never
waiting on a row a request holds, because every write to a person of an authoritative directory queues that person itself,
a profile-only PATCH too). Migration 098 does the same once for every account's person at the deploy, deleted ones too:
**limit**: a deleted person is kept 30 days (`scim_deleted_resources`, migration 094), so one the IdP deleted longer ago has
no row to queue and keeps the seat until an owner changes or removes it. The worker recomputes a soft-deleted directory row:
an owner the IdP DELETEd keeps the seat, and once they are no longer exempt it is suspended (source `directory`) **and
deactivated like the request would have done** (the organization's sessions end, the account is suspended under the Q1 rule,
`Directory.User.Deactivated` is recorded, and backendgo gets the one `directory_seat_suspended` hook; a person looked at
again records and sends nothing more). While the directory is authoritative, `PUT /internal/organizations/:id/members/:user_id`
with `role: owner` for somebody who is not already an owner is `409 directory_authoritative_owner`.

## Deactivation and reactivation

In an authoritative directory the request that turns a person inactive (`PATCH`, `PUT` or `DELETE`) runs one transaction: the
seat is suspended (`suspended_source = directory`; the `authz_outbox` queues the seat key), their sessions through or bound
to the organization end, the account is suspended only when this organization manages it, they hold no active seat elsewhere,
no phone credential and no live Health session or consent (then every session, token and Health refresh token ends), and
the audit row is the last statement. Reactivation lifts only what the directory made, and the seat only when the seat rule gives the person one: under
`mapped_groups` a person in no mapped group stays suspended and the worker decides (no `directory_seat_lifted` is sent). An administrator's suspension is never
relabelled or lifted. An exempt person (an owner) is left alone and the owners are alerted. `observing` records only.

## Groups and roles

A mapping (`PUT .../directory/mappings`, an owner with an anchored `scim_group_map` proof) ties a group (keyed by its
external id, else its id) to a role of the organization's own template. `owner` is never mappable. A role carrying an
administrative scope needs `grants_admin`, and `grants_admin` allows exactly the `admin` role. **`ADMIN_SCOPES` now includes
`org:credentials:write`, so a group mapped with `grants_admin` also lets its people create API keys and machine apps.** That
is accepted (admin means admin); say it wherever the mapping is offered. The worker writes `idp` role rows only, never over a
person's own, and the legacy role columns follow. A custom role of the organization (`docs/ORG_ROLES.md`) can never be mapped: the lookup reads `roles` only and `org_idp_group_roles.role_id` is a foreign key to it (`scim_mapping_refuses_a_custom_role`). backendgo's seat write still takes away a member's administrative custom roles while the directory manages the seat.

## Through a setup link

An organization's IT contact can make the directory and tokens from the setup-link portal (intent `scim`, after a fresh
emailed code): `docs/SETUP_LINKS.md`, "Directory sync step". The directory is always `observing`; a link cannot switch it,
dry-run it, map groups, read people or revoke a token it did not make. Its tokens carry `scim_tokens.via_setup_link`.
A link makes tokens only while the directory is `observing`.

**A link-made token never gains a seat's authority later.** While any live token has `via_setup_link`, the switch to
`authoritative`, a resume to it and a seat-rule change while authoritative answer `409 setup_link_tokens_live`: revoke the
token (`DELETE /organizations/:org_id/directory/tokens/:token_id`; `GET .../directory` shows `via_setup_link`), or replace
it with a token you made yourself. The dry run lists them as `setup_link_tokens` (id, label, `created_at`, `setup_link`; no
secret).

## Seat changes and backendgo

SCIM seat changes emit `Organization.Membership.Updated`, always in one shape: actor `system` `scim:<directory id>`,
`targets[0]` = `{type: "user", id: <account>}`, `organization_id`, and `metadata.change` of `directory_seat_created`,
`directory_seat_lifted`, `directory_seat_suspended` or `directory_roles_changed`. Two paths emit it, through the one builder
`scim::audit::seat_event`: the recompute worker (a group-driven change) and the request that deactivates or reactivates one
person (`PATCH`/`PUT` `active`, `DELETE`). The request path emits only when it changed the seat: `directory_seat_suspended`
when it suspended an active seat, `directory_seat_lifted` when it lifted a suspension the directory made. Nothing is sent
while the directory only observes, for an owner (exempt), for a seat an administrator suspended, or for a repeat of the
same change; the hook is dispatched after the commit and never for a rolled-back request.

backendgo acts on the hook (2 Nov 2026, `feat/directory-deprovision`, `authhooks`): `directory_seat_suspended` cuts the
person's clinic access, `directory_seat_lifted` restores exactly what that cut took away. Role mapping into clinic
membership is still not built (pending the founder); created and role changes are only logged there. The OpenFGA seat
(`authz_outbox`, when the seat writer is configured) and the revoked sessions and grants still apply as before.

## Limits

- A `PATCH` (Users or Groups) carries at most 1,000 `Operations`: more is `413`, nothing applied. `ServiceProviderConfig` has no
  field for it (`bulk.maxOperations` belongs to Bulk, which is off), so this is the one place it is written down.
- One request may hand over at most 10,000 members (`POST`/`PUT` body, or the member values of a `PATCH`), and a group document
  in a body is at most 256 KB: `400 invalidValue`. The cap is on what the request supplies, not on what is stored: a group
  with more than 10,000 stored members still takes a `PATCH`.
- Request body: 2 MB (axum's default body limit; the SCIM routes set none of their own).

## Security

- Tokens: opaque, hashed at rest, looked up once by hash, compared in constant time, per-token (600 a minute) and
  per-directory (1,200 a minute) budgets. A token for another directory is a failure.
- Failed authentication: 20 a minute per (address, directory), then ten minutes of `429`, counted in the cache before any
  database read; a cache outage answers `503`. Unknown hashes are remembered for five minutes.
- The filter parser puts no text into SQL (typed equalities, bound values). A directory touches only its own organization.
- Step-ups are anchored per organization and spent with `spend_account_proof_for_org_in`.
- `scim_request_errors` holds method, route, status and kind only (30 days). Deleted directory rows go after 30 days;
  erasing an account scrubs its directory rows.

## Metrics

`treato_id_scim_requests_total{outcome}`, `treato_id_scim_queue_pending`, `treato_id_scim_queue_failed`,
`treato_id_scim_queue_oldest_pending_seconds`, `treato_id_scim_deprovision_waiting_seconds`.

## Running the conformance tools

In a fresh virtualenv in its own empty directory:

```bash
python3 -m venv venv && ./venv/bin/python -I -m pip install scim2-cli==0.7.1 scim2-tester==0.6.4
# a harness server on a treato_test_* database and a redis-server (prints the URL and the token)
source ~/.treato-auth-test-db.env   # slot 1, in your own schema
cargo test -p treato-api --bin treato-api scim_harness_server -- --ignored --nocapture
SCIM_CLI_HEADERS="Authorization: Bearer <token>" ./venv/bin/scim2 --url <base url> test -v
```

Result of the build run (1 Nov 2026): **222 checks passed, 1 error, 2 skipped.** The error: removing `active` is not
observable because `active` is always present (it defaults to true). The skips: a search across several resource types
(`POST /.search` is `501`). authentik's SCIM provider needs containers (a Boat sandbox), and Microsoft's validator and
Okta's runner need a public URL (DEV, with the founder's go): none was run.

## Tests

| Promise | Test |
|---|---|
| Gate, limiter, discovery | `scim::middleware_tests` |
| Filters never reach SQL | `scim::users_tests`, `scim::filter_sql` unit tests |
| Matching and creation | `scim::users_write_tests`, `handlers::sso_directory_tests` |
| Entra and Okta forms | `scim::users_patch_tests`, `scim::groups_tests`, `scim::patch` unit tests, `scim::flow_tests` |
| Management and step-ups | `handlers::scim_admin_tests`, `handlers::setup_scim_tests` (the setup-link side), `scim_authority_tests`, `scim_mappings_tests`, `scim_view_tests` |
| Enforcement | `handlers::scim_enforcement_tests`, `sso_flow` unit tests |
| Deactivation | `scim::deactivation_tests`, `handlers::scim_deactivate` unit test |
| Worker and queue | `scim::worker_tests`, `crates/storage/tests/scim_queue.rs` |
| Provenance, exemption | `crates/storage/tests/scim_provenance.rs`, `scim_cores.rs` |
| People who stop being owners, migration 098, no co-owner by seat write | `crates/storage/tests/scim_owner_requeue.rs`, `scim::worker_tests`, `handlers::internal_directory` tests, `scim_authority_tests` (`no_owner`, pause code) |
| Retention, erasure | `crates/storage/tests/scim_retention.rs` |

## Live test 3 Nov 2026 (Keycloak SAML, authentik SCIM, DEV only)

**What ran.** A claude-workspace test run, 3 Nov 2026 08:30 to 09:05 IST, against **DEV Treato ID only** (`devauth.treatoapp.com`,
Dokploy app `hBkjK4hajwFfDvK-0lo_D`). Self-hosted **Keycloak 26.4.7** (SAML IdP, realm `treato-test`, dev mode) and **authentik
2026.8.5** (SCIM client) in Docker on one Boat sandbox (`--type small`, deleted afterwards). Chromium (Playwright) on the sandbox
carried every SAML redirect and POST; IdP metadata went in as XML (`metadata_xml`), not by URL. Synthetic people only
(`alice.test`, `bob.test`, `carol.test`, `dan.test`, `erin.owner`, `frank.admin`, `grace.test` at `ssotest-1103.borrro.com`),
no patient data, no production. `SCIM_ENABLED=1` and `ENTERPRISE_SSO_ENABLED=1` were set on DEV for the run only.

**Not claimed.** Entra, Okta, ADFS and Shibboleth are still **unverified**. backendgo was **not wired** (below).

Test organization on DEV: slug `idp-live-test-1103`, id `6341221b-4e14-4dc8-872e-3ec6479749ab`, directory
`5e8bb8a9-23ef-47e9-a179-ee2b268951f9`, domain `ssotest-1103.borrro.com` (a throwaway label on the founder's `borrro.com` zone:
the Cloudflare session in the founder's Dia browser was signed in to the account that holds only `borrro.com`, not the account
that holds `treatoapp.com`). The TXT record `_treato-verification.ssotest-1103.borrro.com` was added, verified (`200`, `verified`)
and deleted (Cloudflare API `GET` returns no record, public DNS returns none).

### SAML (phase C)

| Case | Result | Evidence |
|---|---|---|
| SP-initiated sign-in | **pass** | `GET /sso/idp-live-test-1103/login` 307 to Keycloak, `POST .../acs` 303, `POST /sso/handoff` 200, `POST /web/session` 204, `GET /profile` 200 with the Keycloak user's address. Three users, JIT seat created (policy `auto_provision_users` was on). |
| Signed AuthnRequests | **pass** | Keycloak client set to *Client signature required*. Control: Treato unsigned, Keycloak answers "Invalid requester". Then `sign_requests: true` (draft, submit, approve with a TOTP proof): the redirect carries `SAMLRequest,RelayState,SigAlg,Signature`, `SigAlg` rsa-sha256, sign-in completes. |
| Encrypted assertions | **pass, with Keycloak settings** | Response signed, assertion encrypted with `aes128-gcm` + `rsa-oaep-mgf1p` and an OAEP **SHA-1** digest: sign-in completes. Keycloak 26.4 defaults (`aes256-gcm` + `rsa-oaep`; then `aes128-gcm` + `rsa-oaep-mgf1p` with the default SHA-256 digest) are refused: `Interaction.SignIn.Submit` error `assertion_encryption_unsupported`, the browser sees "Single sign-on did not finish". See the Keycloak recipe below. |
| IdP-initiated single logout | **pass, both bindings** | Keycloak logout: HTTP-POST (server to server) ended 4 sessions (`Organization.Sso.SessionsEnded {"count":4}`), saved session `GET /profile` 200 to 401. HTTP-Redirect (front channel): `GET /sso/.../slo` with `SAMLRequest,SigAlg,Signature` answered `303` to Keycloak with `SAMLResponse,SigAlg,Signature`, session 200 to 401. |
| SP certificate rotation | **pass** | `sp-key/rotate` (active `16bf7585…`, next `7d2a4c93…`): metadata then lists two signing and two encryption certificates; sign-in still works with Keycloak on the old certificate. Keycloak on the **next** certificate while Treato still signs with the active one: "Invalid requester" (expected: Keycloak holds one certificate). After `sp-key/promote`: sign-in works with the new certificate (signed, encrypted). A Keycloak still encrypting to the **retired** certificate also signs in (retired key decrypts). |

### SCIM (phase E, authentik)

| Case | Result | Evidence |
|---|---|---|
| Create user (observing) | **pass** | authentik pushed 7 people and 5 groups: `linked` 2 (accounts with an SSO link), `pending_create` 4, `unlinked` 1 (`akadmin`, outside the domain). Queue held 7 rows while `observing`, as designed. |
| Update | **pass** | Renaming a user in authentik showed in the directory view within seconds. |
| Authoritative switch with dry run | **pass** | `409 dry_run_required` before a dry run, `409 auto_provision_enabled` before the policy change, then `PUT .../state` 200. The queue drained to 0 (`failed 0`) in under 10 seconds: **worker running on DEV**. 4 managed accounts and seats created (`directory_seat_created`). |
| Groups and mapping | **pass** | Two mappings (`doctor`, `nurse`) gave the roles; moving a person from one group to the other changed the role (`directory_roles_changed`). `admin` mapping with `grants_admin` was not run. |
| Deactivate | **pass** | authentik `is_active=false`: seat suspended, `Organization.Membership.Updated` with `metadata.change = directory_seat_suspended` (actor `system`, `scim:<directory id>`), `Directory.User.Deactivated {account_suspended, seat_suspended}`; the saved session went 200 to 401; a new SSO sign-in is "Your organization has removed your access" (`deprovisioned`). |
| Reactivate | **pass** | `directory_seat_lifted`, `Directory.User.Reactivated`; sign-in works; the worker restored the `doctor` role about 8 seconds later. |
| Not in the directory | **pass** | Keycloak user with a seat but no directory person: "Your organization has not given you access yet" (`not_provisioned`). |
| SCIM `DELETE` | **pass** | `Directory.User.Deleted` plus the same suspension. |
| Manual admin is suspended | **pass** | `admin` row set by an owner, deactivated in authentik: seat `suspended` (owners-only rule of 2 Nov). |
| Owner exemption | **pass** | Ownership was transferred to a directory person, who was then deactivated in authentik: seat stayed `active`, `Directory.Exempt.Deactivated {"alert":"directory_exempt_person"}`, no `directory_seat_suspended`. |
| Admin cannot revoke tokens or pause | **pass** | `403 owner_required`, `403 directory_admin_cannot_pause`. |
| backendgo receives the event | **not wired** | PR #200 (`feat/directory-deprovision`) merged 03:00 UTC and DEV backendgo deployed it at 03:07 UTC (`POST https://devapi.treatoapp.com/api/webhooks/treato-id` without a signature answers `503 alert webhook unavailable`: the route exists, `TREATO_ID_WEBHOOK_SECRET` is not set there). Missing: that secret on backendgo DEV, a Treato ID webhook endpoint (`/admin/webhooks`, a platform admin) to that URL with the same secret, and the synthetic people as members of a clinic. `Organization.Membership.Updated` is in the DEV audit; no delivery was observed. |

### Recipes that worked

* **Keycloak** (client for the SP metadata): sign documents on, client signature required with the SP *signing* certificate,
  encrypt assertions on with the SP *encryption* certificate, encryption algorithm `aes128-gcm`, key algorithm
  `rsa-oaep-mgf1p`, digest `sha1`, name id `email`, mappers `email`, `firstName`, `lastName`. Logout: backchannel works
  (Keycloak logs `Unknown saml response` because Treato answers its POST with a `303` carrying the LogoutResponse: harmless).
* **authentik**: the default SCIM user mapping sends `emails[].type = "other"`, which this build never matches
  (`crates/api/src/scim/resource.rs:378-397`): **every person was `unlinked`** until a copy of the mapping with
  `"type": "work"` was used (no longer needed after 3 Nov 2026: see the address rule); groups need no change.

### Findings

1. **Dry run under-reports (bug). Fixed 3 Nov 2026** (`crates/storage/tests/scim_dry_run.rs`; the dry run now counts the accounts and
   seats the switch creates for `pending_create` people, and reports `would_create_account`). As found: `crates/storage/src/scim.rs:2243-2290` (`dry_run`, the filter at line 2264
   `su.user_id IS NOT NULL AND su.link_state IN ('created','linked')`) counts only people who already hold an account. With 4
   `pending_create` people in a mapped group the dry run said `would_create_seat: 0`, `would_suspend: 0` (twice); the switch then
   created 4 accounts and 4 seats within 10 seconds. Expected: a count for the accounts the switch would create (the report has
   no field for it). The owner decides on a number that is wrong exactly in the common first-switch case.
2. **authentik default mapping (docs gap, design choice). Fixed 3 Nov 2026:** a person with no `work` entry now matches on the
   `primary` address, else the only address (see "Which address"); several indistinguishable addresses stay `unlinked` with
   `email: ambiguous_email` in the audit row. The "copy the mapping with `type: work`" workaround in the recipe above is no
   longer needed.
3. **`sign_requests: true` is not live until approved (docs wording). Fixed 3 Nov 2026 in `docs/SAML.md`** (draft, submit, owner approval
   with a fresh passkey or TOTP proof; `change_class: immediate` is a label only). As found: `docs/SAML.md` says turning signing on "is immediate";
   on DEV it was saved as a draft (`change_class: immediate`), live `false` until submit and approve with an anchored proof. If
   "immediate" means "no waiting period", say so.
4. **Encryption refusal names no cipher in the audit (docs/code, minor). Fixed 3 Nov 2026:** the row now has `metadata.encryption`
   (`refused` and the key transport, digest, MGF and data cipher URIs) and the admin's test result has `result.encryption`;
   the Keycloak settings that work are in `docs/SAML.md`. As found: `docs/SAML.md` says the audit reason carries the
   cipher's name; the `Interaction.SignIn.Submit` row had `reason: assertion_encryption_unsupported` and nothing else (the name
   may only be in the admin test result, which was not run). Keycloak admins hit this with its defaults: add the recipe above.
5. **Ownership transfer is a one-way door for a test (note).** `transfer-ownership` makes the new owner the only owner and the
   previous owner an admin; a directory-created account has no anchored factor, so nobody can revoke a token or archive the
   organization afterwards (`owner_required`). The exemption case therefore ran last.

### State left on DEV

`SCIM_ENABLED=0` and `ENTERPRISE_SSO_ENABLED=0` (both were unset before), DEV redeployed, `dev_check` 9/9. The test organization,
its verified domain, SAML connection (Keycloak is gone, so it cannot sign anyone in) and directory remain, owned by the
directory-created `erin.ownerperson` account. **The directory token `3db9c924-dbf4-459b-995c-c7ed329b2df1` is still live in
the database** (nobody can revoke it any more); with `SCIM_ENABLED=0` every `/scim/v2/*` request is `404`. Revoke it, or archive the
organization, as a platform admin before ever turning `SCIM_ENABLED` on for DEV.
