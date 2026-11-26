# Tokens and developers: signing-key rotation, JWT templates, machine apps and API keys, Events API and log streams, OpenAPI client, environments (Wave 4)

*   **Author:** Claude Code (EGM design template, design sub-agent), for the Treato founders
*   **Status:** Draft, revision 3. Two fresh-context reviews are resolved in the appendix: a
    code-accuracy review (round 1: 3 Blockers, 18 Majors, 10 Nits) and an implementation-readiness
    review (round 2: 2 Blockers, 17 Majors, 14 Nits). The founder approved building Wave 4; the
    engineering decisions below carry their reasons, and only product decisions are open questions.
*   **Date:** 2026-10-30
*   **Scope:** `docs/PARITY_PLAN.md` "Wave 4: tokens and developers", items 1 to 6.
*   **Evidence level:** source read on local `main` at `35fc100` (30 Oct 2026) and re-checked
    against the working tree for revision 2. Another agent is editing this checkout, so every line
    hint is a starting point and each commit re-greps it. backendgo was read on `origin/main`
    (`e80c19d6`, fetched 30 Oct 2026) through `git show`; treato-chat and the four apps through
    `git show` and `git grep` only. Vendor claims come from the Clerk, WorkOS, GitHub and Hey API
    pages named under "Additional Resources", read on 30 Oct 2026 through a fetch tool that
    summarises pages; a vendor claim marked "not found" means the page did not say. Nothing was
    built or run. Source is not deployment proof.
*   **Entry criteria:**
    *   Migration numbers below are `<n1>` to `<n5>`, assigned at commit time above the highest on
        local and on `origin/main` (`repo-workflow` skill, step 2). Local `main` has migrations up
        to 071 with gaps at 052 and 054-056; SSO phase B, phase E and Wave 6 plan more
        (`enterprise-sso-scim-phase-e.md`, `protection-wave6.md`). None of the five tables exists
        today.
    *   Revocation on production is code-gated (D19) until backendgo's JWKS cache drops keys that
        leave the JWKS (finding F1 below). That is a backendgo change, not made here. Rotation
        needs only the dev drill.
    *   Org M2M tokens do not need a backendgo change: their distinct issuer makes backendgo refuse
        them (D10). The cross-repo drill in §Verification Plan proves it on DEV before M3a reaches
        production.

--------------------------------------------------------------------------------

## Terms

*   **Signing key:** an RSA key pair whose private half signs access tokens and ID tokens, and whose
    public half is published at `/.well-known/jwks.json`.
*   **Key ring:** the set of signing keys one process holds: one signer and every key it still
    verifies with.
*   **Template:** the per-app definition of extra claims added to that app's access tokens.
*   **Machine app (M2M app):** an organization-owned client that signs in with the
    client-credentials grant and acts as itself, never as a person.
*   **API key:** an opaque secret owned by an organization, checked by calling Treato ID.
*   **First-party machine client:** the existing `treato-backend` client (`middleware.rs`
    `is_machine_client`): first-party, confidential, no redirect URI. It reaches `/internal/*`. It
    is seeded from env; a platform admin can also create one with `POST /clients` (a first-party
    client needs a step-up proof), and its scopes are whatever the admin grants.
*   **Event:** an audit log v2 row. **Hook event:** an event whose audit key maps to a webhook
    catalogue name (`HookEvent::for_audit_key`).
*   **Deployment:** one running Treato ID with its own database: DEV or production.

## Overview

Wave 4 gives developers (the founders' own services, and later hospitals' software) the tools Clerk
and WorkOS give theirs: rotate the signing key without a sign-out, add per-app claims to tokens,
create keys and machine apps per organization, read an event feed, stream the audit log to a SIEM,
call Treato ID through one generated client, and always know which deployment the console is
showing. Six items, one design, built in the order of §Build order.

## The Problem

Each item is a gap found in source on `35fc100`.

1.  **One signing key, no rotation.** `crates/api/src/main.rs:256-286` loads one RSA key from the
    `RSA_PRIVATE_KEY` env var, else `keys/rsa_private.pem`, else generates one in memory (then the
    `kid` changes at every restart). A set `RSA_PRIVATE_KEY` that fails to decode silently falls
    back to the file or a fresh key (`main.rs:262-275`). `crates/auth/src/keys.rs` builds the one
    `RsaKeyPair`; `jwt.rs:273-306` gives `JwtService` one encoding key and one decoding key;
    `discovery.rs:65-67` serves a JWKS of exactly one key. Replacing the key means replacing the
    env var and signing everyone out. `keys.rs` (lines 214-286) and `handlers/token.rs:1625`
    hand-write base64, against the rule "never hand-roll".
2.  **No per-app claims.** `claims.rs` builds the `treato` block the same for every app. User public
    metadata already rides in every token (`treato.public_metadata`, 1,024 bytes), including for
    apps that do not need it. No app can ask for less or for different fields.
3.  **Keys and machine apps do nothing.** `POST /account/api-keys` answers 501
    (`handlers/api_keys.rs`) and nothing in the service accepts a key (`validate_api_key` there is
    dead code). The client-credentials grant works (`token.rs:652-790`) but is only meaningful for
    a machine client: `is_machine_client` needs `first_party`, a secret and no redirect URI, and
    the only such client is seeded from env (`main.rs:936`) or created by a platform admin. An
    organization cannot own a credential.
4.  **No feed and no stream.** Audit log v2 (migration 027) and webhooks v2 (028) exist, but a
    service can only be pushed hook events by webhook, or read the console export through a
    browser session (`admin_middleware` refuses an `Authorization` header, and the organization
    audit routes take a person's session too). No machine credential reads events, and nothing
    sends audit rows to a SIEM. A pull feed needs a cursor a reader can resume from. Audit rows
    already have one: `record_event` assigns each timestamp under the chain-head lock, so
    `(timestamp, id)` order is chain order (§Item 4). No route exposes it ascending.
5.  **Four hand-written clients.** The apps call Treato ID through their own code: website
    `lib/auth/api.ts` (172 lines) plus 16 route handlers under `app/api/auth/*`; clinic
    `src/lib/auth-client.ts` (177) and `src/lib/server/sign-in.ts`; Health `src/lib/api/auth-api.ts`
    (328) and `security-api.ts` (355) with strict zod 4 schemas; doctor app
    `src/lib/api/client.ts` (497, zod 4). Each has its own error handling. There is no OpenAPI
    document and no `packages/` directory in treato-auth.
6.  **Which deployment is this?** DEV (a push to `main` deploys it) and production (a manual
    Dokploy deploy) run the same code with different env vars, and the console does not say which
    it is.

## Goals

*   **G1.** A platform admin can add a new signing key, publish it, switch the signer to it after
    verifiers have fetched it, and retire the old key after its last token expired, with no forced
    sign-out. Emergency revocation removes a key at once.
*   **G2.** The `kid` of the key running today does not change on the first deploy of this work
    (program design W8 requires `kid` continuity).
*   **G3.** An app (OAuth client) can have a template that adds named claims from a closed list of
    user and organization fields, under a size cap. An app without a template gets the same claims
    as today (only the per-token `iat`, `exp` and `jti` differ).
*   **G4.** An organization owner or admin can create API keys and machine apps for that
    organization: hashed, expiring, scoped, shown once, revocable. A resource server verifies them
    for real.
*   **G5.** A service reads a cursor-paginated event feed with its own credentials, with no event
    skipped and none repeated across pages. The founder can stream every audit event to a Datadog,
    Splunk or generic HTTPS sink.
*   **G6.** treato-auth publishes an OpenAPI 3.1 document covering every route the four apps call
    and every new Wave 4 route, and a generated TypeScript client package that the apps can adopt.
*   **G7.** The console says DEV or production on every page and links to the other deployment.

## Non-Goals

*   **App adoption of `@treato/auth-client`.** That is W7 (`docs/PARITY_PLAN.md`, W3.3 and W3.4 in
    the program design). Wave 4 ships the document and the package, not the app changes.
*   **The package's web and native adapters and screens** (W3.2b to W3.2d).
*   **New algorithms (ES256, EdDSA) or a KMS.** Keys stay RS256, as every verifier expects
    (backendgo parses only `kty: RSA`; treato-chat matches the configured algorithm).
*   **Retiring the legacy HS256 verification fallback** in `jwt.rs:744-775`. It is a standing risk;
    it is not part of this wave.
*   **Personal (user-owned) API keys.** Open question Q1.
*   **Custom claims at the top level of the token**, Clerk-style integrations (Hasura, Supabase),
    and per-template lifetimes. Open question Q8.
*   **An S3 log sink and per-organization log streams.** Open question Q3.
*   **Several environments in one instance.** `docs/PARITY_PLAN.md` says it is not planned.
*   **backendgo changes.** This design names the ones that are needed (F1, and a regression test
    that an `iss` mismatch is refused) and does not make them.
*   **New SMS features.** None are touched.
*   **Feature flags.** None, with one deliberate exception: `SIGNING_KEY_REVOKE_ENABLED` gates
    revocation on production (D19), because revocation there would look done while backendgo still
    trusts the key. Every new route is new, and every other changed behaviour is either opt-in (a
    template exists; a key exists) or a new refusal code.

## Open Questions

Only product decisions are here. Engineering choices are in §Decisions with their reasons.

*   **Q1. Personal API keys.** Clerk and WorkOS let a user own a key (WorkOS ties it to an
    organization the user belongs to). **Recommendation: no.** Keys belong to organizations only.
    A person-owned key outlives their seat, and Treato has no use case for it. `POST
    /account/api-keys` keeps answering 501, with a message that points to organization keys.
*   **Q2. Who manages keys.** **Recommendation:** an Owner or Admin seat held **directly** in the
    organization, through a new scope `org:credentials:write` that the Owner and Admin roles get
    (not inherited from a parent organization), with a fresh step-up proof to create a key or
    credential, and no new "developer" role. A platform admin may list, revoke and disable but not
    create: a created secret is shown once to the person who made it, who should be the
    organization's own. An SSO-bound session cannot do it (route policy `Refuse`), until the person
    widens the session through the existing `sso_session_widen` step-up.
*   **Q3. Log stream scope and sinks.** **Recommendation:** platform-level streams only (the
    founders' SIEM), sinks Datadog, Splunk HEC and generic HTTPS. Add per-hospital streams and an
    S3 sink when a customer asks. WorkOS offers both (§Item 4); a per-organization stream would
    send staff IPs and user agents to a third party, which needs a DPDP review first.
*   **Q4. Can an organization read its own events?** **Recommendation: yes, with an allowlist of
    the five `Organization.*` hook events, and no names, IP addresses or user agents.** The feed
    carries what webhooks carry without `include_pii`. That keeps actor and target **ids** (user
    UUIDs), which are pseudonymous, not anonymous: for an organization they are its own seats,
    people it already lists (`org:members:read`). The patient-owns-identity rule (founder, 22 Oct
    2026) holds because a patient is never a seat holder and no allowlisted event carries a
    patient id.
*   **Q5. Scope registry owner and backendgo's timing.** Treato ID cannot define backendgo's scopes.
    **Recommendation:** ship the registry with Treato ID's own scopes (`events:read`,
    `org:members:read`, seeded by `<n3>`) and let the founder register backendgo scopes when backendgo verifies keys.
    Until then an organization can create keys and apps only with those scopes. (Org M2M tokens are
    already refused by backendgo because of their issuer, D10; accepting one there takes a
    backendgo verifier written for them, not a registry entry.)
*   **Q6. Automatic rotation.** **Recommendation: manual only,** with a console warning at 180 days
    of key age. An automatic rotation is a deploy-time surprise for verifiers that cache keys.
*   **Q7. Package registry and name.** GitHub's npm registry names a package `@<owner>/<name>` and
    the owner here is `Treato-Private-Limited`. **Recommendation:** publish `@treato-private-limited/
    auth-client` to GitHub Packages and let each app alias it to `@treato/auth-client` with an npm
    alias, so imports match the plan. The alternative is a private `@treato` scope on npmjs.com.
    Either way each app's build needs a read token (Expo EAS, Dokploy). The founder picks.
*   **Q8. Where custom claims go.** **Recommendation: `treato.custom`,** nested, so a template can
    never overwrite `sub`, `roles`, `org_id` or `scope`. Top-level claims only if a named
    integration needs them.

## Critical User Journeys (CUJs)

### CUJ 1: Rotating the signing key

*   **Given**: a platform admin with a console role and a fresh step-up proof; the key `a1b2c3d4` is
    active; backendgo and treato-chat cache the JWKS for 5 minutes.
*   **When**: the admin presses "Rotate" on the Signing keys page.
*   **Then**: the JWKS lists `a1b2c3d4` and a new key `e5f6a7b8` (status "pending"); tokens are still
    signed by `a1b2c3d4`. After 30 minutes every instance signs with `e5f6a7b8`. `a1b2c3d4` stays in
    the JWKS for the longest token lifetime plus 15 minutes, then disappears. No user is signed
    out. An access token signed before the switch still verifies until its own `exp`.

### CUJ 2: An app gets its own claims

*   **Given**: an admin on the Applications page for `treato-clinic`; a doctor has public metadata
    `{"specialty": "cardiology"}`; the clinic organization has public metadata `{"plan": "pro"}`.
*   **When**: the admin saves a template with `specialty` from `user.public_metadata.specialty` and
    `plan` from `org.public_metadata.plan`, previews it for that doctor, and the doctor signs in.
*   **Then**: the doctor's `treato-clinic` access token carries `treato.custom = {"specialty":
    "cardiology", "plan": "pro"}`. A token for any other app has no `custom`. Private metadata
    cannot be named in a template.

### CUJ 3: A clinic's software calls an API

*   **Given**: a clinic owner who signed in with a passkey (not SSO) and a registered scope
    `org:members:read`.
*   **When**: the owner creates an API key named "HIS sync" for 90 days with that scope, copies it
    once, and the clinic's service sends it as a bearer token to a resource server, which calls
    `POST /internal/api-keys/verify`.
*   **Then**: the answer is `{valid: true, org_id, scopes, expires_at}` for the clinic's own
    organization. After the owner revokes the key, the next verification says `{valid: false}`. The
    page never shows the secret again.

### CUJ 4: The founder streams the audit log

*   **Given**: a Datadog API key and the site `datadoghq.com`.
*   **When**: a platform admin creates a log stream and sends the test event.
*   **Then**: every audit event written after the stream was created reaches Datadog in order,
    at least once. If Datadog is down for an hour, the console shows `failing` after about five
    minutes, the stream keeps retrying at most five minutes apart, and it catches up in order within
    one retry period of Datadog coming back.

### CUJ 5: Which deployment is this?

*   **Given**: an admin signed in to the DEV console.
*   **When**: any console page loads.
*   **Then**: a persistent "DEV" badge and a title prefix show, with a link to the production
    console. An API key made here starts `tsk_dev_`; one made on production starts `tsk_live_`, and
    production refuses `tsk_dev_` keys without a database lookup.

## Technical Plan (Architecture)

### Decisions

| # | Decision | Reason |
|---|---|---|
| D1 | Signing keys live in a database table, private halves sealed with the existing `SecretBox` (AES-256-GCM, `SECRETS_MASTER_KEYS`), and **only when `SecretBox` is enabled**; without it the process keeps today's single env or file key and rotation is refused. The ring's decoding keys come from the unsealed private keys, never from a stored public key. The env or file key is only the seed for an empty table. | A console rotation must survive restarts and reach every instance; an env var cannot. `SecretBox` and its rotation pass already protect TOTP, webhook and SSO secrets: no new crypto. `SecretBox` is off without a master key and then stores plaintext (`crypto.rs:205-208`, `233-236`), and anyone who can write the table could add their own key; a key that is not sealed and authenticated is never trusted. |
| D2 | A new key is published as `pending` for 30 minutes before it signs. | The slowest known verifier cache is 5 minutes (backendgo lazy refresh, treato-chat TTL); backendgo skips a fetch within 30 seconds of the last attempt (F2). 30 minutes is six cache lifetimes. |
| D3 | A retired key stays in the JWKS for `max(access TTL, impersonation TTL, HEALTH_ACCESS_TTL_SECS) + 15 minutes` (today 15 + 15; Health tokens live 900 s, `mobile_auth.rs:6`). ID tokens use the access TTL (`token.rs:~577`). | A token signed just before the switch must verify until its `exp`. |
| D4 | A key's `kid` keeps today's derivation (first 8 bytes of SHA-256 of the modulus, hex). | G2: the running key must keep its `kid`. The table's primary key rejects a collision. |
| D5 | Templates are structured JSON (`{"from": "...", "default": ...}`), not a string language. | Nothing to parse means no template injection and nothing to fuzz; serde validates it; the console edits it as rows. It costs copy-paste from Clerk. |
| D6 | Custom claims nest under `treato.custom`, and only on access tokens of the app that owns the template. | Q8. A closed set of claim names inside one object cannot shadow a registered or Treato claim. |
| D7 | API key and machine-credential secrets are 256 random bits from `OsRng`, stored as the raw SHA-256 digest (32-byte BYTEA) and compared with `subtle`. No Argon2. | A high-entropy random secret needs no slow hash; Argon2 on every verification would make the verify route a CPU target. `JwtService::hash_refresh_token` returns hex text for the `tokens` table; these columns hold the 32 raw bytes. |
| D8 | Keys are verified by a call (`/internal/api-keys/verify`), not by the resource server. | Instant revocation; Clerk and WorkOS both verify by API call (§Item 3). |
| D9 | Machine apps are rows in their own table, with ids `m2m_<hex>`, not rows in `oauth_clients`. | `oauth_clients` carries consent, redirect, `first_party` and the Applications page; an organization-owned client there would risk becoming a machine client (`is_machine_client`) and reaching `/internal/*`. |
| D10 | Org M2M tokens have `iss = "<issuer>/m2m"`, `sub = "m2m:<client_id>"` and `aud = ["treato-api"]`, and only a new `JwtService::verify_org_m2m_token` (RS256 through the ring, no HS256 fallback) accepts them. `treato-api` is not added to the base audiences. | backendgo pins `iss` to the issuer but checks neither `aud` nor scope on its default path (`jwks_auth.go:722-740`, `origin/main`), so a token with the normal issuer would pass there as a user. A different issuer is refused by every existing verifier (`verify_access_token` here, backendgo, treato-chat) without changing any of them. A non-UUID `sub` is a second line (`middleware.rs:297,544`). |
| D11 | The event feed orders by `(timestamp, id)` ascending on `idx_audit_ts_id`. No new column. | `record_event` sets `timestamp = max(event.timestamp, head.timestamp + 1 µs)` under the chain-head `FOR UPDATE` lock and moves the head in the same transaction (`storage/audit.rs`: "`(timestamp, id)` order is chain order"). Commits are serialized on that row, so a reader that has seen a position has seen every row that will ever sort before it (F3). |
| D12 | Log streams are a pull worker over the same `(timestamp, id)` order with a checkpoint per stream, not rows in the webhook queue. | Streams carry every audit key; webhooks carry only the `HookEvent` catalogue, and one queue row per event per stream would multiply writes. |
| D13 | OpenAPI by `utoipa` 5 with hand-listed paths, not an axum router wrapper. | Routes are registered through `ProtectedRoutes`; a wrapper means rewriting 316 registrations. A route recorder gives the same completeness check (§Item 5). |
| D14 | Deployment identity is two env vars, not a database setting. | It is a property of the process and of Dokploy, like `JWT_ISSUER`. |
| D15 | Every new route behind `auth_middleware` declares its SSO-bound policy as `Refuse`. | `route_policy.rs` is deny by default for `auth_middleware` routes only (`route_policy.rs:4-12`); key and credential creation stay out of a session the IdP only proved employment for. Admin, service and developer routes sit outside that table. |
| D16 | Developer routes live under `/developer/v1/*`, each registered explicitly (no `nest`), not under `/v1/*`. | `/v1/mobile-auth/*`, `/v1/security/*` and `/v1/sessions*` are Health routes behind `auth_middleware` with `{"error":{"code","message"}}` bodies (`routes.rs:201-311`, `route_policy.rs`). A second auth model and error shape under one prefix would confuse clients and the OpenAPI document. |
| D17 | A key change reaches every instance through Postgres `LISTEN/NOTIFY`, backed by a 10-second epoch poll and a rate-limited reload on an unknown `kid`. | `NOTIFY` is sent inside the transaction that changes the key and is delivered on commit, and the database is already required. Dragonfly is optional and falls back to in-process (`cache.rs`), so a security signal must not depend on it. |
| D18 | Signing-key and log-stream writes need the console Owner role and a step-up proof. | They decide who can mint tokens and where audit data goes. Today only three routes need Owner (`required_console_role`, `console_guard.rs:138-143`). |
| D19 | On production, `revoke` answers `409 revocation_not_enabled` until `SIGNING_KEY_REVOKE_ENABLED=1`; rotation is not gated. | backendgo never drops a key that leaves the JWKS until F1 ships (`jwks_auth.go:868`), so a production revoke would look done and not be. A procedural hold on K6 is not enough: any manual production deploy of `main` after K4 would expose the route. This is the one flag in the wave. |
| D20 | `verify_access_token` stays synchronous and returns `UnknownKid`; one async wrapper `AppState::verify_bearer` reloads the ring (rate-limited) and retries once. | The unknown-`kid` reload needs a database read, and the verifier and all minters are synchronous with 66 call sites in 23 files (`jwt.rs:341-720,744`). Only the request-path callers change. |

### Findings that shape the design

*   **F1. backendgo never drops a key.** `fetchJWKS` only adds to `keyCache` (`gateway/middleware/
    jwks_auth.go` on `origin/main` `e80c19d6`, line 868 inside the loop over the fetched keys;
    nothing deletes): a key that leaves the JWKS stays trusted in backendgo until it restarts.
    Retirement is harmless (the key has no live tokens). **Revocation is not:** a revoked key would
    still verify in backendgo. The fix is small (replace the map after a successful fetch that
    returned at least one key), and production revoke stays gated (D19) until it ships. Even then backendgo
    refreshes lazily: only a request that carries a known `kid` starts a background refresh, when
    the last fetch is older than 5 minutes (line 753), so **a revoked key can verify in backendgo
    for up to 5 minutes plus one request** (the residual window in Item 1). treato-chat's cache
    stores the fetched key list per URL and looks like it replaces it; its drill (K6) confirms
    that.
*   **F2. Both verifiers already handle rotation on the add side, with a delay.** backendgo
    fetches on an unknown `kid` through one `singleflight` group, but not within 30 seconds of the
    last fetch *attempt*, success or failure (`lastAttempt`, lines 808-812): inside that window the
    fetch is skipped and the token is refused (`key not found`, 401). It refreshes lazily every 5
    minutes (above). treato-chat refreshes on TTL 5 minutes, retries every 30 seconds, and serves
    stale keys for 24 hours on a fetch error (read in revision 1, not re-read). D2 is built on
    those numbers; they also set the emergency-revoke gap in Item 1.
*   **F3. Audit order is chain order.** `AuditStore::record_event` (`storage/audit.rs`, from line
    306) takes the chain-head row `FOR UPDATE`, sets `timestamp = max(event.timestamp,
    head.timestamp + 1 µs)`, inserts and moves the head in one transaction. Commits are serialized
    on that row and each new row's `(timestamp, id)` is above every earlier commit's, so an
    ascending `(timestamp, id)` cursor on `idx_audit_ts_id` (migration 027) cannot skip a committed
    chained row. The `id` is random but only breaks ties, and timestamps of chained rows never tie.
*   **F4. Legacy audit writes are chained too.** `record_audit` (`audit.rs:289`) delegates to
    `record_event`, so every legacy call is keyed and chained. Only rows written before migration
    027 (no key, no hash; reads show them as `Legacy.<action>`) sit outside the chain, and they are
    older than every chained row. A feed that starts at the head never reaches them. No caller of
    `record_audit` moves.
*   **F5. `/admin/*` refuses bearer tokens** (`console_guard.rs` header). A service with its own
    credentials therefore cannot use `/admin/audit/events`; the feed needs routes under
    `service_middleware` (`/internal/*`) or a new `developer_middleware` (`/developer/v1/*`).

### Build order

V1 (environments; it supplies `DEPLOYMENT_NAME`, which K1 needs), K1-K6 (keys), R1 (route recorder
for every route), E1 (audit cursor query), T1-T3 (templates), M1-M4 (machine apps and keys, with M3
split into M3a and M3b), E2a-E2b (developer middleware, then the feed), E3a-E3d (log streams), E4,
O1-O3 (OpenAPI and client), D1 (docs). Keys go first after V1 because they change every token's
trust path and need the longest dev soak. R1 comes before M3a so the "no org token on any route"
test has a complete route list. E2b needs M3a for the org feed.

### Item 1. Signing-key rotation

**Today.** One key, no store, one `kid`, no overlap (§The Problem 1). The program design requires
`kid` continuity across deploys (W8.2, W8.4), which only holds because nothing ever rotates it.

**Clerk.** Clerk publishes a JWKS per instance (Backend API, or the Frontend API path
`/.well-known/jwks.json`) and a "JWT Verification Key" in the dashboard for networkless
verification. I did not find a Clerk page describing how it rotates keys, so the comparison here is
thin: the overlap rule below is the general JWKS practice (publish the new key before it signs; keep
the old key until its tokens expire), not a statement about Clerk.

**WorkOS.** The M2M and AuthKit docs say verifiers fetch the environment's JWKS (`.../oauth2/jwks`)
and verify with `jose`'s `createRemoteJWKSet`; the pages read do not describe rotation or a
customer-facing control.

**Design.** Keys are rows; the console lists them and rotates. A key is trusted only if it is
sealed and authenticated.

```text
                 rotate (admin + step-up)        +30 min          rotation again         +verify_until
   (generate) ──────────────► pending ───────────► active ─────────────────────► retired ─────────► expired
                               in JWKS             signs                          in JWKS             private key wiped
                               does not sign       in JWKS                        does not sign       not in JWKS
   any state except expired ── revoke ──► revoked (not in JWKS, private key wiped, tokens refused)
```

*   **Tables** (migration `<n1>`; the DDL is in §Data model). `signing_keys`: `kid` (TEXT primary
    key), `alg` (`RS256` only), `private_sealed` (TEXT: the `v1.` `SecretBox` blob of the PKCS#8
    PEM, AAD `signing_key:<kid>`; NULL once expired or revoked), `status`, and the timestamps. There
    is no stored public key: the JWKS and the verification keys come from the unsealed private key.
    Partial unique indexes allow one `active` row and one `pending` row. `signing_key_epoch`: a
    one-row counter bumped by every change (below).
*   **Trust rules** (the table can be written by anyone with database write access; the master key
    cannot):
    1.  A signing key is stored and loaded only when `SecretBox::is_enabled()`. Without
        `SECRETS_MASTER_KEYS` the table is not used: the process keeps today's single env or file
        key in memory, `rotate` and `revoke` answer `409 secrets_master_key_required`, and a table
        that already has rows on a public bind is a boot refusal (its keys cannot be opened). A
        public bind without a master key is already a config problem (`config.rs:696-701`).
    2.  On load a row is used only if `SecretBox::is_encrypted(private_sealed)` and it decrypts
        under its own AAD. A plaintext PEM, a blob sealed for another `kid`, or a `pending`,
        `active` or `retired` row whose `private_sealed` is NULL is skipped with a warning and
        never used.
    3.  The decoding key is derived from the unsealed private key, and the derived `kid` (D4) must
        equal the row's `kid`.
    4.  A row that is `expired` or `revoked` (private half wiped) is dropped from the ring and the
        JWKS.
    5.  The secrets-at-rest rotation never seals a signing-key value that is not already a `v1.`
        blob (see "Secrets rotation" below), so rotating the master key cannot turn a planted
        plaintext row into a trusted one.
    6.  What a database writer can still do: change a status column (for example re-activate a
        `retired` key whose private half has not been wiped yet) or delete rows. They cannot add a
        key that signs tokens. Test `planted_unsealed_row_is_ignored` (K1): a plaintext PEM row, an
        `active` row with NULL `private_sealed`, and a blob sealed for another `kid`.
*   **Boot (SecretBox enabled).** If the table is empty, import the key the process loads today as
    `active` with its existing `kid` (`INSERT ... ON CONFLICT DO NOTHING`, safe with several
    instances). The seed comes from one function in `keys.rs` that both places reading
    `RSA_PRIVATE_KEY` use (`main.rs:258` and `:398` decode it differently today). It strips ASCII
    whitespace and accepts padded and unpadded base64, as the hand-written decoder did, so the
    `kid` cannot change (K1 test: a 76-column-wrapped base64 PEM). A set `RSA_PRIVATE_KEY` that
    does not decode is a boot refusal on a public bind (today it silently falls back, which changes
    the `kid`) and a warning on a loopback bind. `TREATO_ALLOW_INSECURE` does not bypass this
    refusal: that flag downgrades the config checks in `config.rs`, and a changed `kid` is never a
    local-only risk. If the table has rows, the env or file key is ignored with a warning: the
    database wins, so an old env var cannot undo a rotation. With no key anywhere,
    `DEPLOYMENT_NAME=production` refuses to start (today it only warns); other deployments
    generate one and store it (`DEPLOYMENT_NAME` comes from V1, which is built first).
*   **No usable signer.** If the table has rows but trust rules 2 to 4 leave no `active` row, boot
    refuses on a public bind; on a loopback bind it warns, generates a key and stores it. A reload
    whose snapshot has no `active` signer counts as a failed reload: the previous ring is kept, an
    error is logged and the audit event `SigningKey.NoActiveSigner` is written (at most once an
    hour per instance). The one exception is when the previous signer has since been revoked or
    wiped: then minting answers 503 (`Error::NoSigner`). In ring mode a token is never signed with
    HS256; the HS256 fallback at `jwt.rs:582-590` stays only for the single-key mode above. Test
    `ring_without_active_key_refuses_boot_and_keeps_last_ring` (K2).
*   **Key ring.** `treato_auth_core::keys::KeyRing` holds one immutable snapshot `{epoch, signer,
    verifiers}` behind `RwLock<Arc<Snapshot>>` (std; no new crate): the active encoding key, and a
    map `kid -> DecodingKey` for every `pending`, `active` and `retired` row it could unseal. A
    reload builds a new snapshot and swaps it in one step, so readers never see a half-loaded ring
    and no lock is held across an await. Pending keys are in the ring so an instance that switched
    signer early is still verified by a slower one. A failed reload keeps the last snapshot and
    logs; it never empties it.
*   **Cross-instance refresh (D17).** Every transaction that changes `signing_keys` (rotate,
    promote, expire, revoke, the boot import) bumps `signing_key_epoch` and ends with
    `SELECT pg_notify('signing_keys_changed', ...)`, so Postgres delivers it when the transaction
    commits. One background task per instance holds a dedicated `sqlx::postgres::PgListener`
    connection and reloads the ring on a notification, **then** publishes the new epoch in the
    snapshot. Two more triggers cover a lost notification: a poll every 10 seconds that reads the
    epoch (one row) and reloads only when it changed, and a reload after the instance's own
    writes. The listener reconnects with backoff and reloads on every reconnect. This needs a
    direct Postgres connection, not a transaction-pooling proxy; K2 checks that on DEV.
*   **Verify.** `JwtService::verify_access_token` stays a synchronous function over the current
    snapshot. It reads the header, requires `alg = RS256` and a `kid` in the snapshot, and
    verifies with that key. A `kid` that is not in the snapshot returns the new
    `Error::UnknownKid(kid)` (it is `InvalidToken` for every caller that does not retry), with no
    fallback to another key. The existing issuer, audience and expiry checks stay as they are. A
    token whose header is not RS256 still goes to the HS256 branch (`jwt.rs:764`), which checks the
    legacy secret and uses no ring key (Non-Goals). `verify_org_m2m_token` (D10) never reaches it.
*   **Unknown-`kid` retry (D20).** One async wrapper, `AppState::verify_bearer(&str)`, calls
    `verify_access_token`; on `UnknownKid` it awaits `ring.reload_rate_limited()` (at most one
    reload every 5 seconds per instance, one in flight, so a flood of random `kid`s costs one query
    per 5 seconds) and retries once. Every request-path caller in `crates/api` switches to it: the
    bearer checks in `middleware.rs` (`auth_middleware`, `userinfo_middleware`, `service_middleware`,
    the developer middleware) and `web_session.rs`, and in `handlers/` `authorize.rs`,
    `token_exchange.rs`, `switch_org.rs`, `social.rs`, `impersonate.rs`, `step_up.rs`,
    `mfa_policy.rs`, `internal_erasure.rs`, `upstream.rs`, `device.rs`, `claims.rs` and `mod.rs`
    (the K2 commit re-greps: 66 call sites in 23 files today, of which `jwt.rs`'s own tests and the
    test modules keep the synchronous call). A caller inside a synchronous function with no
    `AppState` keeps the synchronous call and treats `UnknownKid` as a refusal; the K2 commit
    message lists any such caller.
*   **Signer.** The mint paths read the snapshot's signer synchronously. There is no signer-side
    reload: the listener or poll task reloads first and publishes the epoch afterwards, so an
    instance stops signing with a revoked key as soon as its reload completes.
*   **Residual windows (stated, not hidden; accepted by the founder, 30 Oct 2026).** In
    treato-auth, a revoked key stops signing and verifying at once on the instance that handled the
    revoke, within about a second on the others, and within 10 seconds if their listener is down.
    In backendgo it can still verify for up to 5 minutes plus one request after the F1 fix (lazy
    refresh), and until restart before it. In treato-chat for up to its 5-minute TTL (not
    re-verified). The emergency path (`revoke` with `replace`) has a second gap: a verifier that
    fetched its JWKS in the last 30 seconds refuses tokens with the new `kid` until the window ends
    (F2), so some requests get 401 and the clients refresh. Normal rotation has neither gap (D2).
    The runbook step after an emergency revoke is to restart backendgo and treato-chat; a shorter
    backendgo refresh is a later backendgo change.
*   **Sign sites.** The access-token minters (`jwt.rs:575,633,700`), Health tokens and
    `RsaKeyPair::sign_id_token` callers use the ring's active key. `AppState.rsa_key:
    Arc<RsaKeyPair>` becomes the ring. Every site: `main.rs:41,258-286,424-426,465`;
    `jwt.rs:273` (`with_rsa_key`); `handlers/discovery.rs:67`; `token.rs:611,1047`;
    `device.rs:412`; `upstream.rs:1630,2422`; `sso_oidc_tests.rs:111,3152`;
    `sso_oidc_tests/start_limits.rs:148`; `test_support.rs:113,171,192`. The tests that hand
    `state.rsa_key` to `spawn_stub` or `sign_claims` use a separate `RsaKeyPair` stub key (the
    stand-in IdP's key, not the service's); `test_support` builds the ring from one test key.
*   **State changes** take one transaction-level advisory lock first
    (`pg_advisory_xact_lock(hashtext('signing_keys'))`), so two instances never interleave and
    never deadlock on row locks.
*   **Promotion.** A 60-second task spawned beside the webhook worker (`main.rs:547-551`, with its
    shutdown channel; the retention spawn at 503-542 is the other pattern) runs one transaction
    after the advisory lock:
    1.  `SELECT kid FROM signing_keys WHERE status = 'pending' AND activate_at <= now() LIMIT 1`.
        No row: commit and stop. This guard stops a second instance from retiring a key the first
        has just activated: once the first commits there is no due `pending` row.
    2.  With a row: `UPDATE signing_keys SET status = 'retired', retired_at = now(), verify_until =
        now() + D3 WHERE status = 'active'`, then `UPDATE signing_keys SET status = 'active',
        activated_at = now() WHERE kid = $1 AND status = 'pending'` (retire first, because the
        partial unique index allows one `active` row), then the epoch bump and notification.

    A second transaction expires `retired` rows past `verify_until` and wipes `private_sealed`.
    The storage API is `rotate`, `promote_due`, `expire_due` and `revoke(kid, reason, replace)`
    (all in K3), with typed errors (`RotateError::InProgress`, `RevokeError::LastActiveKey`) that
    K4 maps to `409`.
*   **Routes** (under `admin_middleware`, so no `route_policy.rs` entries; the platform-admin check
    is the console role, as for `/admin/secrets/*`):
    *   `GET /admin/signing-keys`: rows without key material, with `age_days` (Admin).
    *   `POST /admin/signing-keys/rotate` (Owner; step-up `console_signing_key_rotate`): generates
        the key on `spawn_blocking` and creates `pending`; `409 rotation_in_progress` if one exists.
        There is no "activate now": skipping the 30 minutes would sign tokens with a key some
        verifiers have not fetched.
    *   `POST /admin/signing-keys/:kid/revoke` (Owner; step-up `console_signing_key_revoke`, body
        `{reason, replace}`): with `replace: true` the existing `pending` key becomes `active` in the
        same transaction if there is one (it has been published, so verifiers know it), else a new
        key is generated and activated at once (the emergency path, with the gap above). Revoking
        the only `active` key without `replace` is `409 no_signing_key_left`.
    *   **Production gate (D19).** When `DEPLOYMENT_NAME == production`, `revoke` answers
        `409 revocation_not_enabled` until the env var `SIGNING_KEY_REVOKE_ENABLED=1` is set. The
        reason: backendgo never drops a key that leaves the JWKS until F1 ships, so a revoke there
        would look done and not be. Setting the variable is the founder's act once F1 is deployed.
        Rotation needs no gate, only the dev drill.
    *   Audit keys `SigningKey.Created`, `.Activated`, `.Retired`, `.Revoked`,
        `SigningKey.NoActiveSigner`; none is a hook event (all join `UNMAPPED_AUDIT_KEYS`).
*   **Step-up and role.** Three new `ConsolePurpose` variants, serialized `console_signing_key_rotate`,
    `console_signing_key_revoke` and `console_log_stream_change`: `ConsolePurpose::ALL` grows from 24
    to 27 and `valid_step_up_purpose` (`common/src/mobile_auth.rs`) lists them.
    `console_step_up_required = false` switches them off with every other console purpose
    (`console_guard.rs:295-297`). `required_console_role` gains Owner for the rotate and revoke
    routes (K4) and, in E3, for the log-stream write routes (D18).
*   **JWKS.** `GET /.well-known/jwks.json` lists `pending`, `active` and `retired` keys, the active
    one first, with `Cache-Control: public, max-age=60`. The wire shape of each entry is unchanged;
    the array gets longer, which every verifier already handles.
*   **Secrets rotation.** `storage/secrets.rs` gets `STORE_SIGNING_KEY` and `aad_signing_key(kid)`
    beside the other `aad_*` helpers, a count helper, and a rotate loop that pages by `kid`. The
    existing loops select every row not under the active key, plaintext included
    (`NOT starts_with(col, $active)`, `secrets.rs:399-403`), and `SecretBox::rotate` encrypts
    plaintext (`crypto.rs:276-284`); that is right for TOTP and wrong here. The signing-key loop is
    `WHERE kid > $1 AND starts_with(private_sealed, 'v1.') AND NOT starts_with(private_sealed,
    $active_prefix) ORDER BY kid LIMIT $n`: it re-seals only values that are already blobs and
    never seals a plaintext one. `secrets_status` counts a signing-key row that is not a `v1.`
    blob as `untrusted`, a separate number from `plaintext` stragglers, and it does not make
    `safe_to_drop_old_keys` true. Moving `SECRETS_MASTER_KEYS` forward re-seals the blobs. The
    log-stream secrets join the walk in E3, when their table exists.
*   **`kid` continuity test** lives in `crates/api`, not in `upgrade_from_deployed.rs`: it needs
    `RsaKeyPair` and the boot import, and `crates/storage` cannot depend on `treato-auth-core`. It
    uses a fixture PEM committed at `crates/api/src/testdata/wave4_seed_key.pem` and an expected
    `kid` written into the test from a run on the parent commit; the table starts empty, the key is
    imported, and the JWKS `kid` equals the expected one.
*   **Console.** A "Signing keys" page: table, "Rotate", "Revoke", an age warning at 180 days.

### Item 2. Custom claims (JWT templates)

**Today.** `claims.rs` (`build_treato_claims_for_session`, `with_user_extras` 127-148,
`with_public_metadata` 153-165) builds one `treato` block for every app and fits it to a 3,500-byte
claims budget, dropping tenants' scopes, then tenants, then public metadata when it does not fit.

**Clerk.** A template is a JSON object of claims; each value is static or a `{{...}}` shortcode
such as `user.public_metadata.field`, with `||` fallbacks; an unknown shortcode becomes `null`.
`azp, exp, iat, iss, jti, nbf, sub` cannot be overridden. Lifetime (default 60 seconds) and clock
skew are set per template. The page read gives no size limit; Clerk's session-token page advises
keeping custom claims under 1.2 KB because the 4 KB cookie limit would otherwise stop the cookie
from being set. Clerk calls templates by name through `getToken()`.

**WorkOS.** One template per environment, `{{ }}` expressions over `user`, `organization` and
`organization_membership` (`role`, `roles`, `custom_attributes`; `permissions` is refused as an
invalid path), a 3,072-byte limit on rendered output, null top-level keys removed, reserved keys
`iss, sub, exp, iat, nbf, jti`. It renders on user sign-in and consent tokens, not on M2M tokens,
which keep a fixed claim set.

**Design.** Per app, closed sources, nested output, size cap.

*   **Table `jwt_templates`** (`<n2>`): `client_id` (primary key, references `oauth_clients`, cascade
    on delete), `claims` (JSONB), `version`, `updated_by`, `updated_at`.
*   **Shape.**
    ```json
    { "claims": {
        "specialty": {"from": "user.public_metadata.specialty", "default": "general"},
        "plan":      {"from": "org.public_metadata.plan"},
        "role":      {"from": "membership.role"},
        "tier":      {"literal": "gold"} } }
    ```
*   **Closed sources.** `user.public_metadata[.path]`, `org.public_metadata[.path]`, `org.id`,
    `org.slug`, `org.kind`, `membership.role`, `membership.roles`. `org` and `membership` mean the
    session's active organization; with none, the claim takes its default or is left out (WorkOS
    removes null keys the same way). `private_metadata`, email, phone and name are not sources:
    the enum cannot express them. A path has at most 4 segments of `[A-Za-z0-9_-]{1,32}`.
*   **Limits.** At most 16 claims; names `^[a-z][a-z0-9_]{0,31}$`; the saved document at most 4 KiB;
    a literal or default is a string of at most 128 characters, a number or a boolean; a resolved
    value at most 256 bytes compact, else that claim is left out; the rendered `treato.custom` at
    most 1,024 bytes, the same cap as `public_metadata` (`docs/USER_METADATA.md`), and it must also
    pass the existing `fits()` budget. Fit order: `public_metadata` is placed first, then `custom`, so a template never displaces metadata an app already gets; `custom` is dropped before `public_metadata` when the budget is short. Over either cap at mint time: the block is dropped and
    `treato.custom_truncated: true` is set, as `public_metadata_truncated` does. A mint never fails
    because of a template.
*   **Where it applies.** Access tokens of user sessions minted for that `client_id` (code,
    refresh, device, token exchange, SSO and every sign-in path that carries a client): the
    builder gets a `ClaimsRequest` params struct (user, binding, active org, org-type hint,
    client id), because the signature is already at five parameters. Not ID tokens, userinfo,
    impersonation tokens (no client), hosted-page sessions (no client) or M2M tokens. The
    account-page read in `profile.rs:159` passes `client_id = None` (it reads tenants and the
    active org only).
*   **Bound sessions.** Sources read the session's active organization, which the bound builder
    already limits to the bound organization.
*   **Freshness.** A change shows in tokens minted after it (refresh included), the same as
    metadata changes today.
*   **Routes** (admin, cookie session; `PUT` and `DELETE` carry the same step-up as client
    changes, `ConsolePurpose::ClientChange`):
    `GET|PUT|DELETE /admin/clients/:client_id/jwt-template` (`PUT` takes `expected_version`:
    `409 template_version_mismatch`), and `POST .../jwt-template/preview {user_id, org_id?,
    claims?}`, which renders without saving. Preview reads metadata, so it is audited
    (`JwtTemplate.Previewed`, ids only) and rate limited. Errors are coded: `template_invalid`
    with `field` and `reason`, `template_too_large`.
*   **Org public metadata reader.** One new store method (`OrganizationStore`) that selects only
    `organizations.custom_data`, the public metadata column (migration 026, 16 KiB cap), never
    `private_metadata` (migration 053), as `UserAdminStore::public_metadata` does for users.

### Item 3. Machine-to-machine apps and API keys

**Today.** The client-credentials grant (`token.rs:652-790`) authenticates a confidential client by
SHA-256 of its secret in constant time, issues a token whose scopes are recorded in `tokens`, and
for a machine client sets `aud` to the client id and `sub` to the nil UUID. `service_middleware`
(`middleware.rs:586-700`) accepts such a token only from a first-party machine client whose scope
list still names the scope. `POST /account/api-keys` is a 501 and `route_policy.rs:165-167`
declares the three routes `Refuse`.

**Clerk.** Two separate features. *API keys:* tied to a user or an organization, optional scopes
and `claims`, optional expiry (none by default), sent as a bearer token and checked with
`clerkClient.apiKeys.verify(secret)`, which throws for an invalid, revoked or expired key;
`revoke()` is immediate; the secret appears only in the `create()` response; the page does not say
how it is stored. *M2M tokens:* machines made in the dashboard, a machine secret key mints a token
with `secondsUntilExpiration`, and a machine can be scoped to talk only to named machines; JWT-form
tokens are not stored, so Clerk cannot list them, track their last use or revoke them at once.

**WorkOS.** *API keys:* `POST /organizations/{id}/api_keys` (or per user, with an active
membership), permissions as strings, `expires_at` (null means none), `value` returned only at
creation and an `obfuscated_value` afterwards, `POST /api_keys/validations` returns the key object
or null, `POST /api_keys/{id}/expire`, `DELETE`. *M2M applications:* the client-credentials grant
at the AuthKit token endpoint, up to 5 credentials per application, shown once and not expiring;
tokens carry an `org_id` claim naming the customer; verified with the environment JWKS, with token
introspection as an option.

**Design.** Organization-owned only (Q1). Two credentials, because they serve two needs: a key for
a service that can call Treato ID to verify (instant revocation), and an M2M app for a service
that must verify offline (a JWT with a 15-minute life).

*   **Scope registry** (`<n3>`): `developer_scopes(name, description, created_by, created_at,
    retired_at)`. Platform admins manage it (`GET|POST|PUT|DELETE /admin/developer-scopes`,
    console). A key or an app may hold only registered scopes, 1 to 20 per credential. This keeps
    backendgo's scopes out of Treato ID's code (Q5).
*   **API keys.**
    *   Format `tsk_<live|dev>_<id>.<secret>`: `id` is 16 random bytes in base64url (the lookup
        key), `secret` is 32 random bytes in base64url from `OsRng`. The `live`/`dev` marker comes
        from the deployment (item 6); a key with the wrong marker is refused before any lookup. The
        prefix makes the key findable by secret scanners.
    *   Table `org_api_keys` (`<n3>`): `id`, `organization_id` (references `organizations`),
        `name`, `secret_hash` (32 bytes, SHA-256), `scopes`, `created_by`, `created_at`,
        `expires_at` (required), `last_used_at`, `revoked_at`, `revoked_by`. The list shows the
        marker, the first 6 characters of `id` and the last 4 of the secret, never more.
    *   **Expiry is required, at most 365 days, default 90.** Both vendors allow no expiry; a
        forgotten key is the usual leak, and Treato's first consumers are few enough to rotate by
        hand.
    *   Limits per organization: 25 live keys and 10 machine apps; creation has its own counter
        (`org_credentials:<org_id>`, 20 an hour), separate from the invitation budget
        (`INVITATIONS_PER_ORG_PER_HOUR`, `organizations.rs:56`).
    *   **Who may manage.** A new scope `org:credentials:write`, added by `<n3>` (SQL in §Data
        model) to `organization_scopes` and attached to the `owner` and `admin` roles of every
        organization type. A new `require_credential_admin(state, caller, org_id)` in
        `handlers/organizations.rs` runs `sso_binding::require_current_org`, then needs an active
        **direct** seat that holds the scope, through a new `OrganizationStore::direct_scopes(org_id,
        user_id)`. It does not use `effective_scopes` (`storage/organizations.rs:1644`, which
        includes ancestors), so a parent-organization admin cannot create or see a child's
        credentials. Platform admins (`console_power`) may list, revoke and disable but not create
        or rotate. The existing guards do not fit: `require_manage` is for member and settings
        scopes, `sso.rs` `require_org_admin` words its errors for SSO, `require_owner_authority` is
        for owner changes. The new scope lengthens every owner's and admin's tenant scope list in
        the token, which counts against the 3,500-byte budget; M1 measures it.
    *   **Step-up.** Creating an API key, creating a machine app and creating a machine-app
        credential all call `console_guard::spend_purpose(state, headers, user.id, claims,
        "org_credential_create")` (the precedent is `passkey.rs:215`). The purpose is listed in
        `valid_step_up_purpose` (`crates/common/src/mobile_auth.rs`) and is **not** in
        `ANCHORED_STEP_UP_PURPOSES` (that list is for SSO purposes that need a factor anchored for
        one organization): a passkey, authenticator-app or password proof for the signed-in person
        is enough. `console_step_up_required = false` switches it off with every console purpose
        (`console_guard.rs:295-297`). Revoking and disabling need no proof, because they only
        reduce access.
    *   Routes behind `auth_middleware`, each declared `Refuse` in `route_policy.rs` (D15), checked
        by `require_credential_admin`: `GET|POST /organizations/:org_id/api-keys`,
        `DELETE /organizations/:org_id/api-keys/:key_id` (revoke; `:key_id` is the `id` column),
        `GET /organizations/:org_id/developer/scopes`. The response to `POST` is the only time `key`
        appears. Audit `ApiKey.Created`, `.Revoked` (id, name, scopes, expiry; never the secret or
        its hash); both join `UNMAPPED_AUDIT_KEYS`.
    *   **Archive and suspend.** Archiving an organization disables its keys and apps inside
        `OrganizationStore::archive_organization`'s transaction (`storage/organizations.rs:626`; the
        handler is `sso.rs:448`): keys get `revoked_at`, apps get `disabled_at`; restoring does not
        revive them. A `suspended` organization (migration 026 allows it) keeps its rows but every
        verification and token path refuses its credentials while its status is not `active`.
        Disabling an app (a change, a delete, or the archive) also revokes the token rows it has
        been issued, in the same transaction, and `/introspect` answers `active: false` for an
        `m2m_` token whose app is disabled or whose organization is not `active`. Revoking a single
        credential cannot tell which tokens it minted (a token row carries no credential id), so it
        revokes every live token of the app in the same transaction; the app asks for new ones
        with the credential it still has (review fix, 1 Nov 2026).
*   **Verification.** `POST /internal/api-keys/verify` under `service_middleware` with a new scope
    `api_keys:verify` that is added to `backend_client()` (`main.rs:~936`; `ensure_default` merges
    new scopes into the stored client). Body `{key}` (never a URL). It looks up by `id`, compares
    the hash with `subtle` (a dummy hash for an unknown id, so timing does not say whether the id
    exists), and answers `200 {valid: true, key_id, name, organization_id, scopes, expires_at}` or
    `200 {valid: false}`. A storage failure is 503, never `valid: false`. `last_used_at` is updated
    at most once a minute per key. It has its own rate-limit bucket (`apikeys:<ip>`, 600 a minute
    per source address, a new limiter on `AppState` beside `admin_rate_limiter`, through
    `check_shared`; `directory_rate_limit_middleware` reuses the 30-a-minute limiter with a
    different key, so these need new instances), counted apart from the strict 30 a minute that
    `/internal/step-up/consume` and the erasure routes share (`routes.rs:936-939`,
    `main.rs:476`), as `directory_rate_limit_middleware` does for the directory routes. A resource
    server may cache a positive answer for at most 60 seconds.
*   **Machine apps** (`<n4>`; DDL in §Data model): `machine_apps` and `machine_app_credentials`; up
    to 2 live credentials per app so a secret can rotate without downtime (WorkOS allows 5; two is
    enough for add-deploy-revoke). Credential expiry required, at most 730 days, default 365.
    Routes under `/organizations/:org_id/machine-apps` (list, create, patch name, scopes or
    `disabled`, delete = disable and revoke credentials; `POST .../credentials`, `DELETE
    .../credentials/:id`), same guard, step-up (`org_credential_create`, for create and for
    `POST .../credentials`) and `Refuse` policy as keys.
    *   **Secret format.** `tsm_<live|dev>_<cred_id>.<secret>`: `cred_id` is 16 random bytes in
        base64url (the credential's `id`, the lookup key) and `secret` is 32 random bytes in
        base64url from `OsRng`. The client sends the whole string as `client_secret` with its
        `client_id` at `/token`. `/token` splits it, loads the credential by `cred_id` **and**
        `client_id`, hashes the secret with SHA-256 and compares it in constant time with that one
        row (a dummy hash for an unknown id, as for API keys). `hint` is the last 4 characters of the
        secret. The marker follows the deployment, as for API keys.
    *   **Brute force.** The failure counter is keyed `m2m_fail:<client_id>:<ip>` (10 in 15
        minutes), because client ids are public (`azp` in every token): a counter on the client id
        alone would let anyone lock a hospital's integration out. A caller from another address is
        not affected; the existing per-address limiter on `/token` still applies.
*   **Token.** `handle_client_credentials` branches first on the `m2m_` prefix. That prefix and the
    id `treato-api` are reserved: `create_client` and dynamic registration refuse them (admins
    choose client ids today, `handlers/clients.rs:61-100`). The secret check and the failure counter are the ones under "Machine apps"
    above. The granted scopes are the requested subset of
    the app's scopes. Claims: `iss = "<issuer>/m2m"`, `sub = "m2m:<client_id>"`, `aud =
    ["treato-api"]`, `azp = <client_id>`, `org_id` (the existing flat claim),
    `scope`, `iat`, `exp` (access TTL), `jti`; no `treato` block, no `sid`, no `act`. These are the fields of a new `OrgM2mClaims` struct, not of `Claims` (`azp` lives there), and the issuer string is `issuer.trim_end_matches('/') + "/m2m"`. It is signed
    by the ring's active key like every token, so the JWKS needs nothing new; `<issuer>/m2m` is
    not an OIDC issuer and has no discovery document, so a verifier that wants these tokens is
    configured with the JWKS URL and that issuer string. The token record is stored as for
    machine clients, so `/introspect` works; for an `m2m_` client it returns `sub =
    "m2m:<client_id>"`, `aud = ["treato-api"]` and `iss = "<issuer>/m2m"` (today it would return
    the nil UUID and no `aud`, `introspect.rs:116-145`). A disabled app or a revoked or expired
    credential gets `invalid_client`.
*   **Keeping M2M tokens out of the user API (three lines).** (1) The issuer: `verify_access_token`
    pins `iss` (`jwt.rs:780`), so `auth_middleware`, `userinfo_middleware`, `service_middleware`
    and the paths below refuse the token before reading `sub`; backendgo and treato-chat refuse it
    for the same reason (`jwt.WithIssuer`; `claims["iss"] != config[:issuer]`). (2) `sub` is not a
    UUID: `Uuid::parse_str` fails at `middleware.rs:297,544`, and `auth_middleware` and
    `userinfo_middleware` also refuse an `m2m:` prefix explicitly. (3) `service_middleware` needs a
    nil `sub`, exactly one `aud` that names a machine client, and no `sid` or `act`
    (`middleware.rs:664-675`). T13 tests the router walk and the three paths that verify a bearer
    from a request body: token exchange (`token_exchange.rs:162-193`), `/authorize`
    (`authorize.rs:315-326`) and the web-session exchange (`web_session.rs:374-385`).
*   **`developer_middleware`** for `/developer/v1/*` (D16; built in E2a, so it has a route to test;
    new, `middleware.rs`; each route registered explicitly, no `nest`, no `route_policy.rs` entry
    because the routes sit outside `auth_middleware`). **Classifying the bearer:** one starting
    `tsk_` is an API key and goes only to the key verification (in process); anything else goes only
    to `verify_org_m2m_token` (plus the app enabled, the organization `active`, the token record
    unrevoked, the scope present). There is no fallback from one to the other. It inserts a
    `DeveloperCaller {organization_id, credential, scopes}`; every `/developer/v1` handler filters
    by that organization in SQL. Rate limits: an address bucket of 600 a minute before
    authentication, then 120 a minute per credential after it (two new limiters on `AppState`).
    Errors use `ApiError::coded`.
*   **What a resource server does with an org M2M token.** A resource server that wants one
    verifies the JWT against the JWKS with `iss = <issuer>/m2m`, `aud = treato-api` and the scope,
    and reads `org_id`. One configured with the plain issuer (backendgo, treato-chat) refuses it.
    Checked on backendgo `origin/main` (`e80c19d6`): `validateJWT` verifies signature, issuer and
    expiry only (`jwks_auth.go:722-740`); the default path checks neither `aud` nor scope, takes
    `claims.Subject` as the user id (line 222), gives a request with no `treato` block the default
    user permissions (`defaultUserPermissions`, line 375), and `RequireAuth` (line 449) needs only
    a non-empty user id. A token with the plain issuer would therefore pass there as a user, so D10
    changes the issuer instead of relying on scopes. **Cross-repo drill** (DEV, before M3a reaches
    production): mint an org M2M token and call a backendgo route behind `RequireAuth` and a
    treato-chat route; both must answer 401. A backendgo test that an `iss` mismatch is refused is
    asked for, not made here.

### Item 4. Events API and log streams

**Today.** Audit log v2 has filters, a keyset cursor `(timestamp, id)` for the console, a hash chain
and CSV/JSON export (`audit_events.rs`, `storage/audit.rs:520-612`). Webhooks v2 deliver
`WebhookPayload` for the closed `HookEvent` catalogue from `record_event`, after commit, with
sealed secrets, `validate_webhook_url`, retries and replay (`webhooks_admin.rs`,
`storage/webhooks.rs`).

**Clerk.** The pages read describe no event-list API; Clerk's change feed is webhooks.

**WorkOS.** A list-events endpoint: no cursor on the first call, then `after` = the id of the last
processed event, `events` filters by type, `range_start` restarts from a time (mutually exclusive
with `after`), events kept 90 days and a request spans at most 30 days, process an organization's
events in order, event ids match the ids in webhook bodies. Log Streams send audit-log events to
Datadog (HTTP intake with an API key and a regional endpoint), Splunk (HEC token and URL) and S3
(a cross-account role with an external id, one JSON file per event), configured in the dashboard or
by the customer through the Admin Portal.

**Design.** One order (`(timestamp, id)`), two readers (a pull feed and a push stream).

*   **Order (D11, F3).** No migration. A new `AuditStore::events_after(filter, cursor, limit)`
    selects `(timestamp, id) > cursor ORDER BY timestamp, id` on `idx_audit_ts_id` (migration 027),
    with the key list, the `result` rule and the organization filter in SQL. It is separate from
    the console's descending `list_events`. The cursor is `c1.<timestamp µs>.<uuid>` and carries
    no secret. A reader that has seen position P has seen every row that will ever sort before P,
    because every timestamp is set above the chain head's under the head lock. A rolled-back write
    leaves nothing.
    *   **Starting position.** A call with neither `after` nor `range_start` starts at the oldest
        retained row, as WorkOS does. `range_start` starts at the first row with `timestamp >=`
        that time.
    *   **Window bound.** The query reads rows with `timestamp <= cursor_ts + 1 day` (inclusive).
        When the page is not full and that window end is at or before the chain head's
        `last_timestamp` (read in the same statement), `next_cursor` moves to the window end,
        encoded `c1.<window_end µs>.ffffffff-ffff-ffff-ffff-ffffffffffff` (the largest UUID, so every
        row at that timestamp counts as read). A poller on a rarely firing event therefore does not
        rescan the same rows (test `sparse_filter_cursor_advances`).
*   **Feed routes** (one handler, two mounts):
    *   `GET /internal/events` under `service_middleware`, scope `events:read` (added to
        `backend_client()`), platform-wide, optional `organization_id`. Own rate-limit bucket
        (`events:<ip>`, 120 a minute), counted apart from the strict 30 a minute that
        `/internal/step-up/consume` shares (M7).
    *   `GET /developer/v1/events` under `developer_middleware`, scope `events:read`, only the
        caller's organization (`WHERE organization_id = $caller`, in SQL). Limits as in Item 3.
    *   Query `after`, `range_start`, `events` (comma list of hook wire names), `limit` (default
        50, at most 100). `after` and `range_start` together are `400`.
    *   Reply `{object: "list", data: [...], next_cursor, has_more}`. Each item is `{id: <audit
        id>, event, created_at, data}` where `data` is `WebhookPayload::from_audit(.., false)`:
        the same body a webhook gets without `include_pii`, so the two channels share one schema and
        one id (WorkOS does the same). `next_cursor` is always present (the last event's position,
        the window end, or the cursor sent when nothing moved), so a poller persists it after every
        page.
    *   **Which rows appear.** The `events` filter is by hook wire name (`HookEvent::as_str`), not
        by audit key. The SQL key list is the existing `HookEvent::audit_keys()` of the allowed
        events (no reverse map to write: the table and its "every key is mapped once" test already
        exist in `common/src/webhook.rs`). The `result` rule is `HookEvent::fires_for`, pushed into
        SQL as `(result IS DISTINCT FROM 'error' OR key = ANY($keys_of_fires_on_error_events))`. The
        `Organization.Sso.*` audit keys map to `Security.Alert`, so they are not organization
        events here.
    *   **Organization callers** see only the five `Organization.*` hook events (`Created`,
        `Data.Updated`, `Membership.Updated`, `Invitation.Created`, `Invitation.Accepted`), as an
        explicit allowlist. The payload keeps actor and target ids (user UUIDs: pseudonymous, not
        anonymous; the founder accepted this on 30 Oct 2026, Q4) and loses names, IP addresses and
        user agents; ids that look like an email or phone are already redacted by `from_audit`. A
        platform caller sees every hook event, also without `include_pii`.
    *   The person-session routes `/organizations/:org_id/audit` and `/audit/export` (scope
        `org:settings:write`, `authorize_organization_audit`, `audit_events.rs:127-167`) stay as
        they are and return the full stored event. The feed's organization is the credential's, so
        it does not call `authorize_organization_audit`; it uses the same
        `AuditEventFilter.organization_id` condition.
    *   A cursor older than the audit retention floor is `410 cursor_expired` with
        `oldest_available`; the reader restarts with `range_start`. The floor is now minus the
        period of the `audit_log` class in `retention_policies` (`storage/src/retention.rs`,
        `class::AUDIT_LOG`).
*   **Log streams** (`<n5>`; DDL in §Data model): `log_streams(id, kind
    'datadog'|'splunk_hec'|'https', name, endpoint, secret, settings, key_prefixes, status
    'active'|'failing'|'disabled', cursor_timestamp, cursor_id, lease_until, next_attempt_at,
    consecutive_failures, last_success_at, last_error, ...)`. `status = 'disabled'` is the only
    off switch (there is no separate `enabled`). `secret` is sealed by `SecretBox`
    (`STORE_LOG_STREAM`, AAD `log_stream_secret:<id>`) and never returned.
    *   **Worker.** A task ticking every 2 seconds takes a stream whose `status` is not `disabled`
        and that is due (`next_attempt_at <= now()`) with an atomic lease (`UPDATE ... SET
        lease_until = now() + 60 s WHERE id = $1 AND (lease_until IS NULL OR lease_until < now())`),
        reads up to 100 events after `(cursor_timestamp, cursor_id)` in order (optionally filtered
        by `key_prefixes`, matched with `audit_key::is_valid_prefix` semantics against the event
        key), posts them with a 10-second timeout, and on a 2xx moves the cursor with a
        compare-and-swap on the old pair. Delivery is at least once and in order.
    *   **Failure model.** The webhook `retry_delay_jittered` does not fit: its schedule is 60 s,
        5 m, 30 m, 2 h, 6 h, 24 h and it returns `None` after 7 attempts (`common/src/webhook.rs:
        538-564`). A stream uses its own `stream_retry_delay(consecutive_failures)`: 10 s doubling
        to a 5-minute cap, with the same ±20 % jitter, and never `None`. `failing` is set after 5
        consecutive failures (about 5 minutes: 10 + 20 + 40 + 80 + 160 s), with one
        `LogStream.Failing` audit event per transition and one `LogStream.Recovered`. Retries
        continue at the cap until an admin disables the stream, so after an outage the next attempt
        is at most 5 minutes away.
    *   **Retention floor.** A stream whose cursor is older than the audit retention floor (as
        above) skips forward to the oldest retained row and writes `LogStream.EventsLost {from,
        to}` (timestamps).
    *   **Payload.** The `StoredAuditEvent` JSON that `GET /admin/audit/export/v2` returns, so a
        stream carries exactly what the console export carries. New streams start at the current
        head, not at the beginning of history: `cursor_timestamp` and `cursor_id` are set from
        `audit_chain_head.last_timestamp` and `last_id` at creation.
    *   **Sinks** (each sink's wire format is fixed here; E3b only checks it against the vendor's
        current docs). All three send a batch of at most 100 events.
        *   `datadog`: `endpoint` is the site, one of `datadoghq.com`, `datadoghq.eu`,
            `us3.datadoghq.com`, `us5.datadoghq.com`, `ap1.datadoghq.com`, `ddog-gov.com`; the URL is
            `https://http-intake.logs.<site>/api/v2/logs`. Headers `DD-API-KEY: <secret>` and
            `Content-Type: application/json`. Body: a JSON array of `{"ddsource": "treato-id",
            "ddtags": "env:<DEPLOYMENT_NAME>", "service": "treato-id", "message": <the event JSON
            as a string>}`. The `env:` tag is carried in `ddtags`.
        *   `splunk_hec`: `endpoint` is the HEC base URL; the request goes to
            `<endpoint>/services/collector/event` with `Authorization: Splunk <secret>`. Body: one
            JSON object per event, concatenated: `{"time": <epoch seconds>, "source": "treato-id",
            "sourcetype": <settings.sourcetype, default "treato:audit">, "index": <settings.index,
            omitted if unset>, "event": <the event JSON>}`; `env` rides in `event` as a field added
            by the sink.
        *   `https`: `endpoint` is the URL. The body is NDJSON (one event per line,
            `Content-Type: application/x-ndjson`). Authentication is the existing webhook signature
            only (`sign_v1`, headers `webhook-id`, `webhook-timestamp`, `webhook-signature`): the
            `secret` is generated by Treato ID in the webhook secret format, shown once, and is the
            HMAC key; no bearer token is sent (the same value must not travel as a bearer and as a
            key). The `webhook-id` of a batch is the audit id of its first event, so it is stable on
            retry. A receiver that needs a bearer token is not supported in v1 (Future
            Improvements).
    *   **URL safety.** `validate_webhook_url` (`auth/src/webhook.rs:133`) allows loopback,
        including `http://localhost`, and by its own comment does not check the addresses a
        hostname resolves to, so streams do not use it as it is. One function
        `forbidden_ip(IpAddr, allow_loopback: bool) -> bool` holds the list: unspecified and
        `0.0.0.0/8`, loopback (unless allowed), private (`10/8`, `172.16/12`, `192.168/16`),
        link-local (`169.254/16`, `fe80::/10`), CGNAT `100.64.0.0/10`, `198.18.0.0/15` (benchmarking),
        `240.0.0.0/4` and broadcast, multicast, unique-local `fc00::/7`, IPv4-mapped and
        IPv4-compatible IPv6 (judged by the embedded IPv4), NAT64 `64:ff9b::/96`, 6to4
        `2002::/16`, and the cloud metadata address `100.100.100.200` (already blocked for
        webhooks, `webhook.rs:165`). It is used in three places: `validate_stream_url` (which also
        requires `https` and refuses loopback), a `reqwest` custom `dns_resolver` built on the
        `hickory-resolver` dependency already in `crates/auth/Cargo.toml` (as `HickoryProbe` uses
        it; it drops forbidden results and fails on an empty result, which closes the
        hostname-to-private-address gap, DNS rebinding included), and a send-time check of
        IP-literal hosts (a literal never reaches the resolver). The stream client sets
        `.no_proxy()` (reqwest honours `HTTP(S)_PROXY` by default, and a proxy resolves names itself,
        bypassing the resolver) and `redirect::Policy::none()` as the webhook client does
        (`webhook.rs:196`). A failure to build the client is fatal for streams and webhooks alike
        (the webhook client's `unwrap_or_default()` at `webhook.rs:193-199` would otherwise drop the
        resolver and the redirect policy silently). The webhook client gets the same resolver with
        `allow_loopback = true`, so local development keeps working. Tests
        `proxy_env_does_not_bypass_filter` and `ipv4_mapped_ipv6_refused`.
    *   **Routes** (admin, cookie session, Owner role and step-up `console_log_stream_change` for
        create, update, delete and `test`, D18): `GET|POST /admin/log-streams`,
        `PATCH|DELETE /admin/log-streams/:id`, `POST /admin/log-streams/:id/test` (it sends data to
        a third party, so it needs Owner too; `GET` needs Admin). Audit keys `LogStream.Created`,
        `.Updated`, `.Deleted`, `.Failing`, `.Recovered`, `.EventsLost` (never the URL's query or the
        secret); all join `UNMAPPED_AUDIT_KEYS`.

### Item 5. OpenAPI and `@treato/auth-client`

**Today.** 316 route registrations in `routes.rs`; only the protected ones are recorded
(`create_router_recorded`, `routes.rs:26-60`). No OpenAPI. The four apps' clients are listed in
§The Problem 5. The program design already places the package at `packages/auth-client/` and the
document at `crates/api/src/openapi.rs` with `utoipa` (W3.1, W3.2a).

**Clerk and WorkOS.** Both publish an OpenAPI description of their backend APIs and SDKs per
language (WorkOS's reference pages carry the SDK samples read for this design); the question for
Treato is the producer, not the format.

**Design.**

*   **Producer: `utoipa` 5** (OpenAPI 3.1; `utoipa-axum` 0.1.2 pairs with axum 0.7, but D13 does
    not adopt its router). Handlers get `#[utoipa::path]`; request and response types get
    `ToSchema`; `crates/api/src/openapi.rs` lists them in one `#[derive(OpenApi)]`. Errors are
    declared as four schemas and one empty response, because that is what routes send
    (`api/src/error.rs`, `middleware.rs`): `ApiErrorPlain {error: message}`, `ApiErrorCoded
    {error: code, message, ...extra fields}`, `HealthError {error: {code, message}}` and
    `OAuthError {error, error_description}` (`/token` and the other RFC 6749 routes), plus an
    empty 401, 403 or 429 for the middleware refusals that send no body (`middleware.rs:240,297`).
    Each operation lists the shapes its route can send.
*   **Completeness check.** Today's recorder covers routes behind `auth_middleware` only
    (`route_policy.rs:4-12`). R1, before M3a, extends it to record every route with a `RouteClass`
    (same `(method, path)` record; the boot check filters on `Protected`, so it is unchanged). Two
    tests: every documented path is a registered route, and every recorded `Public` or `Protected`
    route whose path starts with one of `APP_CALLED_PREFIXES` is documented. The constant is kept
    in `openapi.rs` and lists the prefixes the four apps use (`docs/READINESS_AUDIT_2026-10-25.md`
    section 1 gives globs and prose, not paths): `/identify`, `/otp/`, `/email/otp/`,
    `/email/verify/`, `/register/`, `/phone/`, `/password`, `/login`, `/logout`, `/refresh`,
    `/token`, `/oauth/`, `/authorize`, `/sessions`, `/profile`, `/security-score`, `/social/`,
    `/account/`, `/2fa/`, `/v1/mobile-auth/`, `/v1/security/`, `/v1/sessions`. `/internal/*` and
    `/admin/*` are left out of the public document on purpose; `/developer/v1/*` is in it;
    `/internal/events` and `/internal/api-keys/verify` go in a second, internal document.
*   **Serving.** `GET /openapi.json` (public, `Cache-Control` 5 minutes). No Swagger UI: its assets
    arrive from a CDN, which the content security policy (report-only today) would block. The
    console gets a reference page that bundles `@scalar/api-reference` with Vite.
*   **Drift.** The document is committed at `packages/auth-client/openapi.json`. A `#[test]` in
    `crates/api` builds it with `ApiDoc::openapi()` (from the annotations, not from the router),
    compares it with the committed file and fails on any difference; with `UPDATE_OPENAPI=1` it
    rewrites the file instead. `treato-api` has no library target, so a separate `bin/` file could
    not import the handler types, and no `lib.rs` refactor is made for this.
*   **TypeScript generator: `@hey-api/openapi-ts`** with its TypeScript, SDK and Zod plugins and
    the fetch client. Reasons: it generates request and response types and Zod schemas from one
    document; the Zod plugin generates Zod 4 by default and has a setting for Zod 3
    (`compatibilityVersion`); the runtime is `fetch`, which React Native, Next.js and TanStack
    Start all have. Health and the doctor app already use Zod 4 and validate responses strictly, so
    generated schemas fit them. The clinic app declares `zod ^3.24`; Zod 3.25 and later ship Zod 4
    under `zod/v4`, so W7 must check the clinic's resolved version. I did not test the fetch
    client or the Zod validators under React Native; O3 does, on the Expo test runner.
    The alternative, `openapi-typescript` with `openapi-fetch`, generates types only and leaves the
    schemas to hand-written Zod, which is the duplication this item removes.
*   **Package.** `packages/auth-client/` in treato-auth, its own `package.json` and lockfile (no
    workspace root exists; `web/` is a separate package), built with `tsup` to ESM and CJS with
    types. Wave 4 ships: the generated client and schemas, one typed error class that tells the four
    error schemas and the empty body apart by shape, and the single-flight refresh with
    `token_stale` retry core (a backendgo response, sent only to requests that carry
    `X-Treato-Client`, program design W6; tested against a stub). Not in Wave 4: W3.2b to W3.2d.
*   **Publishing.** A GitHub Actions job on a tag `auth-client-v*` publishes to GitHub Packages with
    `GITHUB_TOKEN` (`packages: write`); apps pin exact versions. GitHub's docs name a package
    `@<account>/<name>` (their example is `@my-org/test`), so under the current GitHub account the
    package is `@treato-private-limited/auth-client` and apps alias it as `@treato/auth-client`
    (Q7). Reading a private package needs a token in each app's build: `.npmrc` in the app, and a
    secret in EAS and Dokploy. Provenance (`npm publish --provenance`) is on where the registry
    supports it.

### Item 6. Environments

**Clerk.** An application has a Development and a Production instance; an instance dropdown in the
top left of the dashboard switches between them; keys differ per instance (`pk_test` and
`pk_live`); production requires its own domain and SSO credentials, and user data does not move
between them. **WorkOS.** A workspace has staging and production environments; API keys, users,
organizations, connections and webhook endpoints belong to one environment; the key picks the
environment, and the pages read do not describe a dashboard switch.

**Design.** DEV and production are separate deployments with separate databases
(`docs/PARITY_PLAN.md`), so there is nothing to switch inside one instance. The console says which
deployment it is, and links to the other.

*   **Config.** `DEPLOYMENT_NAME` (`development` or `production`) and `PEER_CONSOLE_URL` (an HTTPS
    URL), read with the other env overrides in `config.rs`. Nothing marks a process as production
    today: the checks in `problems_with_env` (`config.rs:651-705`) run on any public bind, and DEV
    binds publicly too. So V1 adds to that list: on a public bind `DEPLOYMENT_NAME` must be
    `development` or `production`, and `PEER_CONSOLE_URL` an HTTPS URL. Every "production" rule in
    this design (no key anywhere refuses to start; the `tsk_live_` marker) keys on
    `DEPLOYMENT_NAME == production`. When `DEPLOYMENT_NAME` is unset (loopback, tests) the key
    marker is `dev`. `TREATO_ALLOW_INSECURE` bypasses the whole list, as it does
    for the existing checks. No other behaviour depends on the name except the key marker and the
    `env:` tag in log-stream payloads.
*   **Route.** `GET /admin/environment` (admin): `{name, issuer, version, peer: {name, url}}`.
*   **Console.** A header badge on every page, a `[DEV]` title prefix, and a link that opens the
    other deployment's console in a new tab. The two consoles keep separate cookie sessions
    because the hosts differ. The exact look comes from the `auth-ui` skill at build time.
*   Nothing copies settings between deployments (Clerk offers "copy development settings" when
    creating production; this wave does not).

### Data model and migrations

Numbers are placeholders, assigned at commit time above the highest version on local and on
`origin/main` (`git fetch origin` first). They sit above phase B (071 to 076), phase E (077 and up)
and Wave 6 if those have landed; the commit-time rule is the only rule. Each file carries its own
rollback note; migrations are append-only.

| n | Migration | Contents | Rollback note (code first) |
|---|---|---|---|
| `<n1>` | `<n1>_signing_keys.sql` | `signing_keys`, `signing_key_epoch` | `DROP TABLE signing_keys, signing_key_epoch`. Valid as is before the first rotation; after one see "Rollback after a rotation" below. |
| `<n2>` | `<n2>_jwt_templates.sql` | `jwt_templates` | `DROP TABLE jwt_templates`; tokens return to the base claims. |
| `<n3>` | `<n3>_org_api_keys.sql` | `developer_scopes` (with two seed rows), `org_api_keys`, the scope `org:credentials:write` | `DROP TABLE org_api_keys, developer_scopes`; delete the scope row. Keys stop verifying. |
| `<n4>` | `<n4>_machine_apps.sql` | `machine_apps`, `machine_app_credentials` | `DROP TABLE machine_app_credentials, machine_apps`. |
| `<n5>` | `<n5>_log_streams.sql` | `log_streams` | `DROP TABLE log_streams`. |

There is no audit migration: the feed reads `audit_logs` through the existing `idx_audit_ts_id`.

**`<n1>`**

```sql
CREATE TABLE signing_keys (
    kid            TEXT PRIMARY KEY CHECK (kid ~ '^[0-9a-f]{16}$'),   -- D4: 8 bytes of SHA-256, hex
    alg            TEXT NOT NULL DEFAULT 'RS256' CHECK (alg = 'RS256'),
    private_sealed TEXT,                  -- 'v1.' SecretBox blob, AAD 'signing_key:<kid>'; NULL once expired or revoked
    status         TEXT NOT NULL CHECK (status IN ('pending','active','retired','expired','revoked')),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by     UUID,                  -- NULL for the boot import
    activate_at    TIMESTAMPTZ,           -- pending: earliest time it may sign
    activated_at   TIMESTAMPTZ,
    retired_at     TIMESTAMPTZ,
    verify_until   TIMESTAMPTZ,           -- retired: last time it stays in the JWKS
    revoked_at     TIMESTAMPTZ,
    revoked_reason TEXT CHECK (char_length(revoked_reason) <= 500)
);
CREATE UNIQUE INDEX uq_signing_keys_active  ON signing_keys ((TRUE)) WHERE status = 'active';
CREATE UNIQUE INDEX uq_signing_keys_pending ON signing_keys ((TRUE)) WHERE status = 'pending';
CREATE TABLE signing_key_epoch (
    id    BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    epoch BIGINT NOT NULL DEFAULT 0
);
INSERT INTO signing_key_epoch DEFAULT VALUES;
```

There is deliberately no check tying `status` to `private_sealed`: trust rule 2 must hold even for
a row that bypassed such a check.

**`<n2>`**

```sql
CREATE TABLE jwt_templates (
    client_id  TEXT PRIMARY KEY REFERENCES oauth_clients (id) ON DELETE CASCADE,
    claims     JSONB NOT NULL CHECK (octet_length(claims::text) <= 4096),
    version    INTEGER NOT NULL DEFAULT 1,
    updated_by UUID,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
```

**`<n3>`**

```sql
CREATE TABLE developer_scopes (
    name        TEXT PRIMARY KEY CHECK (name ~ '^[a-z][a-z0-9_]*(:[a-z0-9_]+){1,3}$'),
    description TEXT NOT NULL DEFAULT '',
    created_by  UUID,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    retired_at  TIMESTAMPTZ
);
INSERT INTO developer_scopes (name, description) VALUES
    ('events:read',      'Read the organization''s event feed'),
    ('org:members:read', 'Read the organization''s members')
ON CONFLICT DO NOTHING;

CREATE TABLE org_api_keys (
    id              TEXT PRIMARY KEY,       -- the base64url lookup id in the key; ':key_id' in routes is this value
    organization_id UUID NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    name            TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    secret_hash     BYTEA NOT NULL CHECK (octet_length(secret_hash) = 32),
    secret_hint     TEXT NOT NULL,          -- last 4 characters of the secret
    scopes          TEXT[] NOT NULL CHECK (cardinality(scopes) BETWEEN 1 AND 20),
    created_by      UUID NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ NOT NULL,
    last_used_at    TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    revoked_by      UUID
);
CREATE INDEX idx_org_api_keys_org ON org_api_keys (organization_id) WHERE revoked_at IS NULL;

INSERT INTO organization_scopes (name, description)
VALUES ('org:credentials:write', 'Create and revoke API keys and machine apps')
ON CONFLICT (name) DO NOTHING;
INSERT INTO organization_role_scopes (org_role_id, scope_id)
SELECT r.id, s.id
FROM roles r JOIN organization_scopes s ON s.name = 'org:credentials:write'
WHERE r.org_type IS NOT NULL AND r.name IN ('owner', 'admin')
ON CONFLICT DO NOTHING;
```

Roles are per `org_type`, and `advertiser_org` has an `owner` role but no `admin` (migration 026,
lines 105 to 139); the `IN ('owner','admin')` join gives each type whichever of the two it has.
Retiring a scope (`retired_at`) stops new credentials from holding it; at use time a key's
verification answer and an app's granted scopes are intersected with the registry's non-retired
scopes, and stored credentials are not rewritten.

**`<n4>`**

```sql
CREATE TABLE machine_apps (
    client_id       TEXT PRIMARY KEY CHECK (client_id ~ '^m2m_[0-9a-f]{32}$'),
    organization_id UUID NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    name            TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    scopes          TEXT[] NOT NULL CHECK (cardinality(scopes) BETWEEN 1 AND 20),
    created_by      UUID NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    disabled_at     TIMESTAMPTZ
);
CREATE INDEX idx_machine_apps_org ON machine_apps (organization_id);
CREATE TABLE machine_app_credentials (
    id           TEXT PRIMARY KEY,           -- the credential id in the secret (see Item 3)
    client_id    TEXT NOT NULL REFERENCES machine_apps (client_id) ON DELETE CASCADE,
    secret_hash  BYTEA NOT NULL CHECK (octet_length(secret_hash) = 32),
    hint         TEXT NOT NULL,              -- last 4 characters of the secret
    created_by   UUID NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at   TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ
);
CREATE INDEX idx_machine_app_credentials_live ON machine_app_credentials (client_id) WHERE revoked_at IS NULL;
```

"Live" is `revoked_at IS NULL` (an index predicate cannot use `now()`); expiry is checked in the
query. At most two live credentials per app is enforced in a transaction that locks the app row.

**`<n5>`**

```sql
CREATE TABLE log_streams (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    kind                 TEXT NOT NULL CHECK (kind IN ('datadog', 'splunk_hec', 'https')),
    name                 TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    endpoint             TEXT NOT NULL,      -- datadog: the site; splunk_hec and https: the URL
    secret               TEXT NOT NULL,      -- sealed (SecretBox): API key, HEC token, or the HMAC key
    settings             JSONB NOT NULL DEFAULT '{}',  -- splunk_hec: {index, sourcetype}
    key_prefixes         TEXT[] NOT NULL DEFAULT '{}',
    status               TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'failing', 'disabled')),
    cursor_timestamp     TIMESTAMPTZ NOT NULL,
    cursor_id            UUID NOT NULL,
    lease_until          TIMESTAMPTZ,
    next_attempt_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    last_success_at      TIMESTAMPTZ,
    last_error           TEXT,
    created_by           UUID NOT NULL,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
```

`ON DELETE CASCADE` on `organization_id` matches `delete_organization`
(`storage/organizations.rs:610`), which relies on cascades.

`STORE_SIGNING_KEY` (K5) and `STORE_LOG_STREAM` (E3) join the secrets-at-rest walk; neither needs a
migration. `crates/storage/tests/upgrade_from_deployed.rs` needs no edit: it applies every file
through `sqlx::migrate!` over the schema deployed at version 22, so the five migrations are
covered.

**Rollback after a rotation.** After a rotation the active key exists only as a sealed blob, and
no export path is built: it would be a second place a private key can leave the database. The
rollback of `<n1>` and of the K1 to K3 code is therefore valid as written only before the first
production rotation. After one, roll forward. If a revert is unavoidable: set `RSA_PRIVATE_KEY` to
the original seed key's PEM (still in Dokploy), deploy the old build (it does not read the table),
and expect up to one access-token lifetime of 401s on tokens signed by the newer key. Refresh
tokens do not depend on the signing key, so nobody is signed out: clients refresh and receive
tokens signed by the seed key.


## Alternatives Considered

### A: Keep the key in env or file and rotate by redeploy (with `kid` overlap by hand)

*   **Pros**: no table, no new code path.
*   **Cons**: a console cannot rotate it; several instances can disagree; overlap depends on someone
    editing two env vars in the right order.
*   **Reason for Rejection**: it is today's state and G1 asks for a console action.

### B: A cloud KMS or Vault holds the private key

*   **Pros**: the private key never leaves a hardware boundary.
*   **Cons**: a new dependency and credentials; signing latency per token; Treato has `SecretBox`
    and its rotation already; `docs/VAULT_INTEGRATION_PLAN.md` is a separate plan.
*   **Reason for Rejection**: more moving parts than this wave needs. The table's `alg` and
    sealed-blob columns let a KMS replace `private_sealed` later.

### C: A string template language with `{{ }}` and `||` (Clerk and WorkOS syntax)

*   **Pros**: copy-paste from vendor docs; familiar to developers.
*   **Cons**: a parser (or a template engine) in the token path; injection and denial-of-service
    cases to test; interpolation inside strings lets a value escape its type.
*   **Reason for Rejection**: D5. The structured form has the same reach (path plus fallback).

### D: Top-level custom claims

*   **Pros**: what Clerk and WorkOS do; works with integrations that read fixed top-level names.
*   **Cons**: a template could name `roles`, `org_id` or `scope`, which backendgo reads
    (`jwks_auth.go` `TreatoClaims`); the reserved-name list would have to be kept in step with
    every consumer.
*   **Reason for Rejection**: Q8; nesting removes the class of bug.

### E: Machine apps as `oauth_clients` rows owned by an organization

*   **Pros**: reuses the client table, console page and `are_scopes_valid`.
*   **Cons**: `is_machine_client` looks at `first_party`, `secret_hash` and redirect URIs; an
    organization-owned row one flag away from `/internal/*` is the wrong shape. `oauth_clients`
    holds one `secret_hash`, so rotation without downtime needs a second table anyway.
*   **Reason for Rejection**: D9.

### F: API keys as signed JWTs the resource server verifies offline

*   **Pros**: no call to Treato ID; Clerk's JWT-form M2M tokens work this way.
*   **Cons**: no instant revocation and no `last_used_at` (Clerk's page says so for its JWT tokens).
*   **Reason for Rejection**: that is what the M2M app is for. Keys are the revocable credential.

### G: A `seq` column assigned under the chain-head lock

*   **Pros**: a compact integer cursor.
*   **Cons**: a migration that backfills and builds a unique index on the append-heavy
    `audit_logs` table inside the boot migration (sqlx runs each file in a transaction, and a
    non-concurrent `CREATE UNIQUE INDEX` blocks writers; `CONCURRENTLY` needs `-- no-transaction`
    and a separate batched backfill job), and a second order for a fact the table already has.
*   **Reason for Rejection**: F3. Revision 1 chose it believing timestamps were not commit order;
    review showed they are, under the head lock. Revisit only if the `(timestamp, id)` scan proves
    slow on production volumes.

### H: Log streams as webhook subscriptions

*   **Pros**: reuses the queue, retry, replay and sealing.
*   **Cons**: the catalogue is closed (a stream must carry sign-in failures and every other key); one
    queue row per event per subscriber; formats differ per sink.
*   **Reason for Rejection**: D12. Streams reuse the sealing, not the queue; the retry schedule and
    the URL check are stream-specific (M8, M9 in the appendix).

### I: `aide` or `utoipa-axum` instead of `utoipa` with a recorder

*   **Pros**: the router and the document cannot drift.
*   **Cons**: both want to own route registration; Treato's `ProtectedRoutes` builder and the boot
    check in `route_policy.rs` would need a rewrite across 316 registrations.
*   **Reason for Rejection**: D13. The recorder tests give the same guarantee at far lower risk.

### J: `openapi-generator` (Java) for the TypeScript client

*   **Pros**: one tool for every language.
*   **Cons**: a JVM in the build; templates that do not target React Native or Zod.
*   **Reason for Rejection**: Treato has one client language.

## Threats and Mitigations

| # | Threat | Mitigation | Test |
|---|---|---|---|
| T1 | A slow verifier meets a token signed by a key it has not fetched, and rejects real users | Pending for 30 minutes (D2); verifiers fetch on unknown `kid` (F2); promotion never skips the wait | Promotion refuses before `activate_at`; ring holds pending keys |
| T2 | Two instances flip the signer at different moments, or one retires the key the other just activated | Pending keys are in every ring, so both verify both; promotion locks, then retires only when a due `pending` row exists | The second promoter runs after the first commits and the new key stays `active`; both at once flip once |
| T3 | A revoked key stays trusted | `revoke` wipes the private half; `NOTIFY`, a 10-second poll and an unknown-`kid` reload make every instance drop it; backendgo needs F1's fix; the residual windows are stated in Item 1 | Two instances on one database: a token signed by the revoked key is refused by the other within the notification delay, and within the poll interval with the listener off; drill timings |
| T4 | An old `RSA_PRIVATE_KEY` env var redeploys a retired key as the signer | The table wins once it has rows; the env key is ignored with a warning | Boot test with a differing env key |
| T5 | The private key leaks from the database, or a forged key is planted in it, or master-key rotation seals a planted one | Sealed with `SecretBox` and AAD per `kid`; stored only with `SecretBox` enabled; ring keys are derived from unsealed private keys; rows that are not sealed are ignored; the secrets-at-rest loop re-seals only `v1.` blobs; `SECRETS_MASTER_KEYS` is outside the database | Sealed blob does not open under another `kid`'s AAD; `planted_unsealed_row_is_ignored`; `rotate_all_never_seals_plaintext_signing_key` |
| T6 | `alg` confusion on verification | `alg` must be `RS256` and the `kid` must be in the ring; no fallback to another key | `alg: none` and an `HS256` header with a wrong secret are refused (characterization: both pass today, `jwt.rs:749,765`); a token signed by the active key with a foreign `kid` is refused (fails today: no `kid` lookup) |
| T7 | A template overwrites `roles`, `org_id`, `scope` or `sub` | Output nests under `treato.custom`; claim names are a fixed pattern | Template with those names stays under `custom` |
| T8 | A template leaks private metadata, email or phone | The source enum cannot name them; the saved document is checked against it | Save with `user.private_metadata.x` is `template_invalid` |
| T9 | A large template or large metadata breaks the token or cookie size | Caps in item 2; `custom_truncated`; the mint never fails | Oversize metadata drops the block and sets the flag |
| T10 | An API key leaks through logs or errors | Logged by `id` only; secrets never in URLs; audit has no secret or hash; the list shows a short hint | Log capture test on create, verify and failure |
| T11 | Timing or enumeration shows which key ids exist | Dummy hash for an unknown id; uniform `valid: false` | Same status and body for unknown id and wrong secret |
| T12 | Brute force on `/token` for an org app, or a lockout of a customer's integration by a stranger | Credential looked up by id and compared in constant time; failure counter per client id **and** address; strict limiter | 11th bad secret from one address refused without checking; the same client from another address still works |
| T13 | An org M2M token is used as a user, or reaches `/internal/*` | Distinct issuer (every verifier refuses it); `sub` is not a UUID; explicit `m2m:` refusal; `service_middleware` needs a first-party client with a nil `sub`; `m2m_` and `treato-api` client ids are reserved | Router walk over R1's list by class (`Protected`, `Userinfo`, `Admin`, `Service` answer 401 or 403; `Public` answers the same with and without the header) plus the three body paths (token exchange, `/authorize`, web-session exchange); drill: backendgo and treato-chat answer 401 |
| T14 | An org admin grants scopes beyond their own organization | Scopes come from the registry; every credential is bound to one `organization_id`; every `/v1` query filters by it in SQL | Org A's key cannot read org B's events |
| T15 | An SSO-bound session creates standing credentials | `Refuse` policy on every new route; step-up needed | Bound session gets `sso_session_org_bound` |
| T16 | Keys outlive their owner or their organization | Organization-owned; archive disables keys and apps; expiry required | Archive disables; expired key invalid |
| T17 | The feed skips or repeats events | `(timestamp, id)` is chain order under the head lock; position-only cursor | Interleaved writers with a poller reading between commits: no committed row is missed or repeated |
| T18 | The feed leaks personal data or another organization's events | Webhook payload without PII; organization filter in SQL; the five `Organization.*` events only for org callers | Org feed holds no name, IP, user agent, email or phone, and only user UUIDs as ids; org A's credential never sees org B |
| T19 | A log stream sends audit data to an attacker's URL | Platform Owner only, step-up, audited, `https` only, a resolve-time address filter, no redirects, sealed secret | Loopback, `http`, private, link-local and CGNAT literals refused; a stub resolver returning a private address fails the delivery; a redirect is not followed |
| T20 | A stalled sink piles up work | A checkpoint per stream, not queue rows; `failing` status and one audit event; skip-forward with `EventsLost` | Sink down: no growth outside the cursor; catch-up in order |
| T21 | The public OpenAPI document exposes internal routes | `/admin/*` and `/internal/*` are excluded from the public document by a test | Public document has no such path |
| T22 | A malicious or stolen package is installed by the apps | Exact version pins, provenance, a read-only token per app build, lockfile review | CI publishes only from a tag |
| T23 | Someone acts on production thinking it is DEV | Persistent badge and title; key marker; the public-bind check on `DEPLOYMENT_NAME` | Console test for badge; `tsk_dev_` refused by production |
| T24 | A flood of random `kid`s forces ring reloads | One in-flight reload, at most one every 5 seconds per instance | 1,000 unknown-`kid` tokens cause at most one reload |
| T25 | Key verification or the feed starves the step-up and erasure routes | Own rate-limit buckets (`apikeys:`, `events:`), apart from the strict 30 a minute | Exhausting the verify bucket does not refuse `/internal/step-up/consume` |
| T26 | The ring has no usable signer (a decrypt failure, a demoted status) and the process falls back to HS256 or to a stale key | No HS256 signing in ring mode; boot refuses on a public bind; a snapshot without an `active` signer keeps the previous ring and raises an error; minting is 503 if the previous signer was revoked | `ring_without_active_key_refuses_boot_and_keeps_last_ring` |

Security review for each commit follows `.claude/skills/security-review/SKILL.md`; the commit body
says "Security review: pass" or names the failing line.

## Non-Functional Requirements

*   **Security and privacy.** Founder invariants hold: nothing here lets an organization own or read
    a person (Q4, T18); keys and apps are organization credentials, never person credentials;
    secrets are sealed or hashed (D1, D7); no new SMS feature.
*   **Performance.** Every user-session mint that carries a client id gains one primary-key lookup
    of `jwt_templates` (there is no way to know an app has no template without it; no cache is
    added), and one organization-metadata read only when a template names it. Verification reads
    an in-memory ring. The verify route is one indexed lookup and one SHA-256. W8's login p95 check
    runs before and after the first deploy.
*   **Rollout and rollback.** No flags except D19. Order on deploy: migrations (they boot with the
    server), the first boot imports the running key (G2: compare the JWKS `kid` before and after;
    production and DEV must already have `SECRETS_MASTER_KEYS` set, or the keys stay in single-key
    mode and rotation answers `409`), then features switch on by use: no template, no key and no
    stream exists until someone creates one. Rotation on production needs only the dev drill
    (rotate on dev while backendgo and treato-chat verify, record the result in the brain's
    Operations notes). Revocation on production additionally needs F1 deployed in backendgo and the
    founder to set `SIGNING_KEY_REVOKE_ENABLED=1`. Rollbacks are the table notes in §Data model,
    including "Rollback after a rotation".
*   **Operations.** `docs/compliance/incident-runbook.md` (W8.6) gains: rotate, revoke, the `kid`
    continuity check, and a failing log stream.
*   **Apps.** No app endpoint changes shape. New refusal codes are on new routes. Opt-in: an app
    sees `treato.custom` only if it has a template; `treato.custom_truncated` only then; the JWKS
    array gets longer; `/account/api-keys` keeps its 501 with a changed message.

## Library choices

| Need | Crate or package | Notes |
|---|---|---|
| JWT sign and verify | `jsonwebtoken` 9 (already) | `DecodingKey::from_rsa_components`; no hand-written JWT code |
| RSA key generation and PKCS#8 | `rsa` 0.9 (already) | Generation and export only; signing stays in `jsonwebtoken`. RUSTSEC-2023-0071 is already ignored in `.cargo/audit.toml`; K1 re-reads that note |
| base64 | `base64` 0.22 (already) | Replaces the hand-written decoders in `keys.rs` and `handlers/token.rs:1625`; the Basic-auth decoder uses a `GeneralPurpose` engine with `DecodePaddingMode::Indifferent` |
| Sealing private keys and secrets | `SecretBox` (AES-256-GCM, `aes-gcm`, already) | |
| Secret hashing and comparison | `sha2`, `subtle` (already) | D7 |
| Randomness | `rand` `OsRng` (already) | |
| HTTP to sinks | `reqwest` (already used by webhooks) | Custom `dns_resolver` on `hickory-resolver` (already a dependency) filters private results |
| OpenAPI | `utoipa` 5 (new) | One line of reason in the manifest: OpenAPI 3.1 from types |
| Viewer | `@scalar/api-reference` (web, new) | Bundled, no CDN |
| TypeScript client | `@hey-api/openapi-ts`, its fetch client and Zod plugin (package, new) | |
| Package build | `tsup` (package, new) | |

No hand-written protocol, token or crypto code is added; K1 removes the hand-written base64 in
`keys.rs` and `token.rs`, and M2 deletes the dead `validate_api_key` and its hand-rolled
comparison (`api_keys.rs:143-185`).

## Additional Resources

*   `docs/PARITY_PLAN.md` (Wave 4); `docs/designs/identity-authorization-program.md` (§7, W3, W8,
    W10.8); `docs/designs/enterprise-sso-scim.md` (§A.5 route policy, `route_policy.rs`,
    `sso_binding.rs`); `docs/USER_METADATA.md`; `docs/ADMIN_CONSOLE_SECURITY.md`.
*   Clerk: [session tokens](https://clerk.com/docs/backend-requests/resources/session-tokens),
    [JWT templates](https://clerk.com/docs/guides/sessions/jwt-templates),
    [API keys](https://clerk.com/docs/guides/development/machine-auth/api-keys),
    [M2M tokens](https://clerk.com/docs/machine-auth/m2m-tokens),
    [environments](https://clerk.com/docs/guides/development/managing-environments).
*   WorkOS: [JWT templates](https://workos.com/docs/authkit/jwt-templates),
    [API keys reference](https://workos.com/docs/reference/authkit/api-keys),
    [M2M applications](https://workos.com/docs/authkit/connect/m2m),
    [Events API](https://workos.com/docs/events/data-syncing/events-api),
    [Log Streams](https://workos.com/docs/audit-logs/log-streams),
    [environments](https://workos.com/docs/authkit/environments).
*   [Hey API Zod plugin](https://heyapi.dev/openapi-ts/plugins/zod);
    [GitHub Packages npm registry](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-npm-registry);
    utoipa 5 and utoipa-axum 0.1.2 on docs.rs.
*   Standards: RFC 7517 (JWK), RFC 6749 section 4.4 (client credentials), RFC 7662 (introspection),
    RFC 8725 (JWT best practice), RFC 6750 (bearer tokens).
*   backendgo `gateway/middleware/jwks_auth.go` and treato-chat `lib/treato_chat/auth*.ex` on `main`.

### Future Improvements

*   **Per-hospital log streams and an S3 sink** (Q3).
*   **Scope-restricted JWT-form API keys** for resource servers that cannot call Treato ID.
*   **Clerk-style top-level claims and per-template lifetime** if an integration needs them (Q8).
*   **Retire the HS256 fallback** after one refresh lifetime on production with RS256 only.
*   **ES256 keys.** `alg` is a column, so adding one means relaxing its check and teaching every
    verifier; not before a verifier needs it.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

Rules for every commit: one task, `git add <exact paths>`, never push, gates in the order of the
`repo-workflow` skill (`cargo fmt`, `cargo clippy -D warnings`, `cargo test --workspace`, DB tests
with `TREATO_REQUIRE_DB=1` against a `treato_test_*` database, `npm run typecheck && npm test` for
`web/`). Each commit's first test is written and seen failing before the code. A row marked ‡ is a
characterization test: it passes on the parent commit by design, so it is run there first to prove
it, it goes through a stable surface (HTTP through `test_support`, a committed fixture, or an
unchanged function), and it compares tokens with `iat`, `exp` and `jti` masked. A test that cannot
compile on the parent (it needs a field or a function the commit adds) counts as failing first.
A commit's tests use only code from that commit and earlier ones. Line hints are for `35fc100` and
are re-grepped before the commit. Every new route behind `auth_middleware` is declared in
`route_policy.rs`; admin, service and developer routes sit behind `admin_middleware`,
`service_middleware` or `developer_middleware` and have no entry there; new errors use
`ApiError::coded`.

### Target commits

| Commit | What | Test that fails first | Files and line hints |
|---|---|---|---|
| **V1** | `DEPLOYMENT_NAME` (unset means `dev` for the key marker), `PEER_CONSOLE_URL`, public-bind check, `GET /admin/environment`, console badge and title. Built first: K1's "production with no key refuses to start" needs it | `public_bind_needs_deployment_name_and_https_peer` (fails today), `unset_deployment_name_is_dev_marker`, `environment_route_shape`; web: badge shows on every page | `crates/common/src/config.rs` 651-705 and its env overrides; new `handlers/environment.rs`; `routes.rs` admin group; `web/src/components/dashboard/*` layout, `web/src/components/Sidebar.tsx`, `web/index.html` title; `docs/DEVELOPER_GUIDE.md` |
| **K1** | `signing_keys` and `signing_key_epoch` tables (DDL in §Data model), store (sealed strings only: `crates/storage` cannot depend on `treato-auth-core`), boot import of today's key through one shared seed decoder, JWKS served from the table; hand-written base64 removed from `keys.rs` and `token.rs:1625` (the Basic-auth decoder keeps accepting unpadded input through a `GeneralPurpose` engine with `DecodePaddingMode::Indifferent`) | `import_is_idempotent_with_two_instances`, `db_key_wins_over_env_key`, `undecodable_rsa_private_key_refuses_boot_on_public_bind` (fails today: silent fallback), `no_key_anywhere_refuses_boot_on_production`, `planted_unsealed_row_is_ignored` (T5), `no_secretbox_means_no_stored_keys`; ‡ `jwks_kid_is_unchanged_after_import` (fixture PEM `crates/api/src/testdata/wave4_seed_key.pem`, expected `kid` hard-coded from a run on the parent commit), ‡ `wrapped_base64_pem_gives_same_kid` (76-column PEM), ‡ `basic_auth_unpadded_still_accepted` | `migrations/<n1>_signing_keys.sql`; new `crates/storage/src/signing_keys.rs` (+ `lib.rs`); `crates/auth/src/keys.rs` (whole file; base64 helpers 214-286; one seed decoder); `crates/api/src/main.rs` 256-286, 395-433, 465; `handlers/token.rs` 1575, 1625; `handlers/discovery.rs` 65-67; kid test in `crates/api` |
| **K2** | `KeyRing` (atomically swapped snapshot), sign with the active key, verify by `kid` over the snapshot, `Error::UnknownKid`, `AppState::verify_bearer` and the callers that switch to it, reload by `LISTEN/NOTIFY` task then epoch publish, 10-second epoch poll; no-usable-signer rules; `JwtService` constructor for tests stays. Tests seed rows through a `#[cfg(test)]` helper (insert a sealed row with a given status, bump the epoch, `pg_notify`), so K2 needs nothing from K3 or K4 | `unknown_kid_is_invalid` (a token signed by the active key with a foreign `kid`: fails today), `retired_key_token_verifies_until_verify_until` (seeded row), `failed_reload_keeps_ring`, `ring_without_active_key_refuses_boot_and_keeps_last_ring`, `unknown_kid_reload_is_rate_limited` (T24), `verify_bearer_retries_once_after_reload`, `two_instances_converge_after_epoch_bump` and `new_kid_token_verifies_on_other_instance` (two `AppState`s on one database, listener on and off; the seeded row is marked revoked), ‡ `alg_none_and_wrong_secret_hs256_refused` (T6) | `crates/auth/src/keys.rs`, `crates/auth/src/jwt.rs` 159-190, 273-306, 575, 633, 700, 744-775 (`UnknownKid`); `crates/api/src/main.rs` (`verify_bearer`, listener task) and every request-path `verify_access_token` caller named in Item 1 (`middleware.rs`, `web_session.rs`, `handlers/{authorize,token_exchange,switch_org,social,impersonate,step_up,mfa_policy,internal_erasure,upstream,device,claims,mod}.rs`); every `rsa_key` site: `main.rs` 41, 258-286, 424-426, 465; `handlers/discovery.rs` 67; `token.rs` 611, 1047; `device.rs` 412; `upstream.rs` 1630, 2422; `sso_oidc_tests.rs` 111, 3152; `sso_oidc_tests/start_limits.rs` 148; `test_support.rs` 113, 171, 192 |
| **K3** | Rotation states, advisory lock, promotion task and storage API: `rotate`, `promote_due`, `expire_due`, `revoke(kid, reason, replace)` with typed errors; audit keys | `promote_refuses_before_activate_at`, `two_promoters_flip_once` (T2: the second runs after the first commits, and a second test runs both at once), `rotate_while_pending_is_in_progress_error`, `revoke_replace_activates_pending_key`, `revoke_only_active_without_replace_is_error`, `revoke_wipes_private_half`, `expire_wipes_private_sealed` | `crates/storage/src/signing_keys.rs`; `crates/api/src/main.rs` 547-551 (spawn beside the webhook worker, with its shutdown channel); `crates/common/src/audit.rs` (`key::ALL` and the constants, ~339-389, 483); `crates/common/src/webhook.rs` (`UNMAPPED_AUDIT_KEYS`; the existing test `every_audit_key_maps_or_is_listed_as_unmapped` fails until the new keys are listed) |
| **K4** | Admin routes: list, rotate, revoke (with `replace`) and the production gate `SIGNING_KEY_REVOKE_ENABLED` (D19); `ConsolePurpose::{SigningKeyRotate, SigningKeyRevoke, LogStreamChange}` (`ALL` 24 to 27), `valid_step_up_purpose`, Owner role in `required_console_role` for rotate and revoke | `rotate_needs_step_up`, `admin_role_cannot_rotate_owner_can`, `rotate_in_progress_409`, `revoke_drops_key_from_jwks` (T3), `revoke_replace_route_activates_pending_key`, `revoke_only_active_without_replace_409`, `revoke_refused_on_production_until_enabled` (D19), token signed by revoked key refused; the existing `every_console_purpose_is_a_valid_step_up_purpose_and_distinct` (`console_guard.rs:433`) fails until `valid_step_up_purpose` lists the new purposes | new `crates/api/src/handlers/signing_keys.rs`; `handlers/mod.rs`; `routes.rs` admin group (~740, `step_up_layer!`); `handlers/console_guard.rs` 138-143, 211 (`ConsolePurpose`, `ALL`); `crates/common/src/mobile_auth.rs`; `crates/common/src/config.rs` (the gate variable) |
| **K5** | Secrets-at-rest walk covers signing keys only: `aad_signing_key`, the loop that pages by `kid` and re-seals only `v1.` blobs, `untrusted` count in `secrets_status`; JWKS `Cache-Control` | `secrets_status_counts_signing_keys`, `secrets_status_counts_plaintext_signing_key_as_untrusted`, `rotate_all_reseals_signing_keys` (paged by `kid`), `rotate_all_never_seals_plaintext_signing_key` (plant a plaintext row, run `rotate_all`, the column is unchanged and the ring still ignores it) | `crates/storage/src/secrets.rs` 22-27, 219-245, 391-432; `handlers/secrets_admin.rs`; `crates/storage/tests/secrets_at_rest.rs`; `handlers/discovery.rs` |
| **K6** | Console Signing keys page; dev rotation drill; incident-runbook entry (rotate, revoke, restart backendgo and treato-chat after an emergency revoke). Production revoke is gated by D19, not by this commit | `web`: page lists keys, rotate asks for step-up, 180-day warning renders | `web/src/pages/dashboard/SigningKeys.tsx` (new), `web/src/App.tsx`, `web/src/components/Sidebar.tsx`, `web/src/lib/api-helpers.ts`; `docs/compliance/incident-runbook.md`; brain `Operations/System runbook.md` |
| **R1** | Route recorder covers every route with a `RouteClass {Protected, Public, Admin, Service, Developer, Userinfo}`; `verify_declared` filters on `Protected`, so the boot check and `PROTECTED_ROUTES` are unchanged. Non-protected groups register through a named builder (`ClassedRoutes`) | `recorder_sees_public_admin_and_internal_routes` (fails today: only protected routes are recorded), `verify_declared_ignores_non_protected_routes` | `routes.rs` 26-60 and the builders; `crates/api/src/route_policy.rs` (`Recorded` gains the class, 409-421; no policy entry) |
| **E1** | `AuditStore::events_after` (no migration): ascending `(timestamp, id)` cursor, oldest-retained start, key list, `result` rule, organization filter, window bound | `cursor_pages_without_skip_or_repeat`, `interleaved_writers_never_skipped` (concurrent `record_event` with a poller between commits), `first_call_starts_at_oldest_retained_row`, `sparse_filter_cursor_advances`, `error_result_rows_only_for_fires_on_error_events` | `crates/storage/src/audit.rs` 289-345, 520-612; `crates/storage/tests/audit_v2.rs` |
| **T1** | `jwt_templates` table, store, and the pure model: closed `ClaimSource`, validation and limits | unit: every limit in item 2 (16 claims, name pattern, 4 KiB, source not in enum, `private_metadata` refused); storage CRUD with `expected_version` | `migrations/<n2>_jwt_templates.sql`; new `crates/common/src/jwt_template.rs`; new `crates/storage/src/jwt_templates.rs`; `crates/storage/src/organizations.rs` (reader of `custom_data` only, 842-853 region) |
| **T2** | Render into `treato.custom` (after `public_metadata`, in that fit order); `ClaimsRequest` params struct; every mint caller passes the client id | `template_adds_custom_for_its_client_only`, `oversize_drops_block_and_flags`, `bound_session_reads_bound_org_only`, `custom_cannot_shadow_roles` (T7; written first, it does not compile until the field exists), `custom_dropped_before_public_metadata_when_over_budget`; ‡ `no_template_claims_unchanged` (through HTTP with `test_support`: sign in on a client with no template and compare the decoded claims with `iat`, `exp`, `jti` masked; run on the parent commit) | `handlers/claims.rs` (top, 56-165, tests 557-630); `crates/auth/src/jwt.rs` 49-90 (`TreatoClaims.custom`, `custom_truncated`); callers of `build_treato_claims_for_session`: `token.rs:1621`, `refresh.rs`, `token_exchange.rs`, `device.rs`, `switch_org.rs`, `login.rs`, `email_otp.rs`, `otp.rs`, `phone.rs` (two), `passkey_login.rs`, `register_email.rs`, `social.rs`, `sso_handoff.rs:246`, `profile.rs:159` (`client_id = None`); tests `org_archive_tests.rs`, `admin_users_tests.rs`, `sso_binding_tests.rs`, `test_support.rs:608` |
| **T3** | Template admin routes with preview and audit keys (`JwtTemplate.Updated`, `.Deleted`, `.Previewed`); console editor on the Applications page | `put_needs_client_change_step_up`, `version_mismatch_409`, `preview_renders_without_saving_and_audits` | new `handlers/jwt_templates.rs`; `routes.rs` admin group next to `/admin/clients/:client_id/rotate-secret` (~741); `crates/common/src/audit.rs` and `common/src/webhook.rs` (`UNMAPPED_AUDIT_KEYS`); `web/src/pages/dashboard/Applications.tsx`; `docs/DEVELOPER_GUIDE.md` |
| **M1** | Scope registry (seeded), `org_api_keys`, `machine_apps`, `machine_app_credentials`, the `org:credentials:write` scope; secret generation and hashing module (key `tsk_`, machine secret `tsm_`) | unit: key and machine-secret formats, 256-bit secret, hash round trip (32 raw bytes), marker mismatch refused before lookup, `hint` is the last 4 characters; storage: limits (25 keys, 10 apps, 2 live credentials), partial live-credential index, scope attached to every `owner` and `admin` role, registry seeded with `events:read` and `org:members:read`; `owner_token_with_new_scope_still_fits_claims_budget` (the scope adds one string to every owner's and admin's tenant scopes, which count against the 3,500-byte budget) | `migrations/<n3>_org_api_keys.sql`, `<n4>_machine_apps.sql`; new `crates/auth/src/api_key.rs`; new `crates/storage/src/{developer_scopes,org_api_keys,machine_apps}.rs`; `lib.rs` |
| **M2** | Organization routes for API keys, scope list and machine apps, with `require_credential_admin` (new `OrganizationStore::direct_scopes`), step-up through `console_guard::spend_purpose` and `Refuse` policy; archive disables inside the archive transaction; audit keys; dead `validate_api_key` removed | `non_admin_member_403`, `parent_org_admin_403`, `platform_admin_can_revoke_not_create`, `create_needs_org_credential_create_step_up`, `bound_session_refused` (T15), `secret_shown_once_and_never_listed`, `archive_disables_credentials` (T16), `suspended_org_credentials_refused_at_use`, `limits_enforced` | new `handlers/org_credentials.rs`; `routes.rs` (protected builder near the org routes); `route_policy.rs` (new `Refuse` entries; the boot equality test must pass); `mobile_auth.rs` (`org_credential_create`); `handlers/organizations.rs` (guard); `handlers/sso.rs` 448 (archive handler) and `crates/storage/src/organizations.rs` 626 (archive transaction, `direct_scopes`); `handlers/api_keys.rs` (501 message; delete 143-185); `crates/common/src/audit.rs` and `common/src/webhook.rs` (`ApiKey.*`, `MachineApp.Created`, `.Updated`, `.Disabled`, `.CredentialCreated`, `.CredentialRevoked`, all unmapped) |
| **M3a** | Org M2M token path: `m2m_` branch in `handle_client_credentials`, credential lookup, per-(client, address) failure counter, `iss`, `OrgM2mClaims`, `verify_org_m2m_token`, reserved client ids, introspection shape, explicit `m2m:` refusals | `org_app_gets_m2m_claims`, `disabled_app_or_revoked_credential_invalid_client`, `failure_counter_locks_one_address_not_the_client` (T12), `reserved_client_ids_refused`, `introspect_shows_m2m_subject`, `m2m_token_refused_on_every_route` (router walk over R1's list: `Protected`, `Userinfo`, `Admin` and `Service` routes answer 401 or 403; `Public` routes answer the same with and without the header; `Developer` routes are covered by E2a; path parameters filled with one fixed UUID; plus the three body paths: token exchange, `/authorize`, web-session exchange; T13), `org_app_cannot_reach_internal`; ‡ `verify_access_token_refuses_m2m_issuer` (the issuer is pinned today) | `handlers/token.rs` 652-790, 1047; `handlers/clients.rs` 61-100 and dynamic registration; `handlers/introspect.rs` 116-145; `crates/auth/src/jwt.rs` (`OrgM2mClaims`, `verify_org_m2m_token`); `middleware.rs` 297, 544 |
| **M3b** | `POST /internal/api-keys/verify` with its own bucket; `api_keys:verify` on the backend client; new limiter instances on `AppState` | `verify_unknown_equals_wrong_secret` (T11), `verify_storage_failure_is_503`, `verify_bucket_apart_from_step_up` (T25), `verify_intersects_with_non_retired_scopes` | new `handlers/internal_api_keys.rs`; `ratelimit.rs`; `AppState` and `main.rs` ~476 (the four new limiters, N6) and ~936 (`backend_client`); `routes.rs` 899-1000 |
| **M4** | Console: Developers tab for an organization (keys, apps, one-time secret dialog); platform scope registry page | `web`: secret dialog shows once; revoked key leaves the live list; scope picker lists only registry scopes | `web/src/pages/account/Org*` (Developers tab), `web/src/pages/dashboard/DeveloperScopes.tsx` (new), `web/src/components/Sidebar.tsx`, `web/src/lib/api-helpers.ts` |
| **E2a** | `developer_middleware` (a bearer starting `tsk_` is an API key and only that path; anything else goes to `verify_org_m2m_token` and only that path; no fallback between them), the developer limiters, a test-only route to exercise it | `tsk_bearer_is_never_tried_as_a_jwt`, `jwt_bearer_is_never_tried_as_a_key`, `missing_scope_403`, `disabled_app_or_suspended_org_401`, `developer_bucket_apart_from_credential_bucket` | `middleware.rs` (`developer_middleware`); `routes.rs` (a `Developer`-class group, `ClassedRoutes`); `ratelimit.rs` |
| **E2b** | `GET /internal/events` and `GET /developer/v1/events` on the E1 query, with their own buckets | `range_start_xor_after_400`, `events_filter_by_wire_name`, `cursor_expired_410`, `org_key_sees_only_its_org` (T14), `org_feed_has_no_pii` (T18), `org_allowlist_is_the_five_organization_events` | new `handlers/events_feed.rs`; `crates/common/src/webhook.rs` (use `audit_keys`, no new map); `routes.rs` 899-1000 plus the `/developer/v1` group; `main.rs` ~936 (`events:read`) |
| **E3a** | `log_streams` table, store with sealed secret and the secrets walk (`STORE_LOG_STREAM`, `aad_log_stream_secret`), worker with lease and checkpoint over a `Sink` trait (a stub sink in tests), `stream_retry_delay`, `failing` and `EventsLost` rules, audit keys | `checkpoint_moves_only_after_2xx`, `outage_catches_up_in_order`, `stream_retry_delay_caps_at_five_minutes`, `failing_after_five_failures`, `lease_is_exclusive`, `cursor_behind_retention_skips_and_audits`, `secrets_status_counts_log_streams`, `rotate_all_reseals_log_streams` | `migrations/<n5>_log_streams.sql`; new `crates/storage/src/log_streams.rs`; `crates/storage/src/secrets.rs` and `tests/secrets_at_rest.rs`; `crates/common/src/webhook.rs` (`stream_retry_delay` beside 538-564; `UNMAPPED_AUDIT_KEYS`); `crates/common/src/audit.rs`; `main.rs` (task) |
| **E3b** | URL safety: `forbidden_ip`, `validate_stream_url`, the resolver filter, `.no_proxy()`, fatal client-build failure; the webhook client uses the same resolver with loopback allowed | `private_loopback_http_and_cgnat_urls_refused`, `ipv4_mapped_ipv6_refused`, `proxy_env_does_not_bypass_filter`, `resolver_dropping_private_results_fails_delivery`, `ip_literal_checked_at_send_time`, `redirect_not_followed`, `webhook_to_localhost_still_allowed` (T19) | `crates/auth/src/webhook.rs` 133-181, 193-199; new `crates/auth/src/net_guard.rs`; `crates/auth/Cargo.toml` (no new crate) |
| **E3c** | The three sinks on the E3b client, wire formats as fixed in Item 4 | stub-sink tests per sink: URL, headers, body shape, `webhook-id` of a batch is stable on retry (`https`), `index` and `sourcetype` honoured (`splunk_hec`), Datadog site allowlist; secret never in a response or log | new `crates/auth/src/log_stream.rs` |
| **E3d** | Admin routes for log streams (Owner, step-up `console_log_stream_change`, `test` included), audit keys | `log_stream_writes_need_owner_and_step_up`, `test_route_sends_one_event`, `secret_never_returned`, `new_stream_starts_at_head` | new `handlers/log_streams.rs`; `routes.rs` admin group; `handlers/console_guard.rs` (`required_console_role`) |
| **E4** | Console Log streams page | `web`: secret hidden after save; failing status renders | `web/src/pages/dashboard/LogStreams.tsx` (new), `web/src/App.tsx`, `web/src/components/Sidebar.tsx` |
| **O1** | `utoipa` dependency, `openapi.rs` skeleton with the four error schemas and the empty response, `GET /openapi.json`, committed document. The document is built by a `#[test]` in `crates/api` (`treato-api` has no library target, so a `bin/` file cannot import its types, and the empty `src/bin` directory is not a target): the test builds `ApiDoc::openapi()`, compares it with `packages/auth-client/openapi.json` and rewrites the file when `UPDATE_OPENAPI=1`. The document comes from the annotations, not from the router. No `lib.rs` refactor | `openapi_json_route_serves_the_document` (fails today: no route), `openapi_document_matches_committed_file`, `openapi_has_the_four_error_schemas` | `Cargo.toml` (one-line reason); `crates/api/src/openapi.rs` (new); `routes.rs` (the route); `packages/auth-client/openapi.json` |
| **O2** | Annotate every route the apps call and the Wave 4 developer routes; internal document | `documented_paths_are_registered`, `every_app_called_route_is_documented` (against `APP_CALLED_PREFIXES`, Item 5), `public_document_has_no_admin_or_internal_path` (T21) | `handlers/*.rs` (annotations), `crates/common/src/*.rs` (`ToSchema`); `crates/api/src/openapi.rs` |
| **O3** | `packages/auth-client`: generation, Zod schemas, error class over the four error shapes, single-flight refresh; publish workflow; Expo-runner check | package: generated client round-trips against the e2e server for identify, OTP, refresh, logout; error class tells the shapes apart; with the `X-Treato-Client` header set, a stub `401 token_stale` triggers one refresh and one retry, and without it the stub's behaviour is passed through; one refresh in flight; fetch and Zod run on the Expo runner | `packages/auth-client/*` (new); `.github/workflows/auth-client.yml` (new); `scripts/e2e.sh` |
| **D1** | Docs: `PARITY_PLAN.md` Wave 4 status, `DEVELOPER_GUIDE.md` (rotation, templates, keys, feed), brain notes | `docs`: link check | `docs/PARITY_PLAN.md` 188-195; `docs/DEVELOPER_GUIDE.md`; `docs/USER_METADATA.md` (link to templates) |

### Verification Plan

*   **Build and lint:** `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`.
    No local Postgres or backend on this Mac (founder rule): DB tests run against the dev server's
    `treato_test_*` databases through `~/.treato-auth-test-db.env`, with `TREATO_REQUIRE_DB=1` and
    `-j2`.
*   **Unit and handler tests:** `cargo test --workspace`; every row's "test that fails first" above.
*   **Upgrade:** `upgrade_from_deployed.rs` applies every file through `sqlx::migrate!` over a copy
    of the deployed schema, so the five migrations are covered without editing it. The `kid`
    continuity test is in `crates/api`, where `RsaKeyPair` and the boot import are available.
*   **Web:** `cd web && npm run typecheck && npm test`; K6, V1, M4, E4 each add component tests.
*   **Package:** `cd packages/auth-client && npm ci && npm run build && npm test`.
*   **Security:** `.claude/skills/security-review` checklist per commit; `cargo audit`.
*   **Drills (dev, by the founder):** (1) rotate on dev, watch backendgo and treato-chat accept the
    new `kid`, retire the old; (2) revoke with `replace` and time how long each verifier takes to
    refuse the revoked key and to accept the new one (F1 first; record the seconds against the
    residual windows in Item 1); (3) create a key, verify it through the backend client, revoke
    it; (4) stream to a Datadog trial and read the feed through `/internal/events`; (5) mint an org
    M2M token and present it to a backendgo route behind `RequireAuth` and to treato-chat: both
    must answer 401 (D10), recorded in the brain's Operations notes before M3a reaches production. Revocation on production stays gated (D19) until F1 is deployed.
*   **Not claimed:** nothing here is deployed or live-checked; a pass on the Linux CI is not a pass
    on production.

--------------------------------------------------------------------------------

## Appendix: Review resolution

### Round 1 (revision 1; egm-codebase-details, fresh context)

Source: `/Volumes/Seagate/Code/treato/.egm/treato-auth-wave4/codebase_review_report.md`. Full
verdicts and evidence: `/Volumes/Seagate/Code/treato/.egm/treato-auth-wave4/goldfish_review_report.md`.
Every finding was checked against the code by the resolving agent: backendgo on `origin/main`
(`e80c19d6`), treato-auth on the working tree. 30 confirmed, 1 partly (N10), 0 wrong. The reviewer
could not read `origin/main`; that mattered once (N10). References below are to this revision.

#### Blockers

| # | Finding | Resolution |
|---|---|---|
| B1 | Org M2M tokens pass backendgo at any scope | Confirmed on `origin/main` (`validateJWT` pins `iss` only; no `aud` or scope; `sub` becomes the user id). Fixed by D10: org M2M tokens carry `iss = <issuer>/m2m` and are accepted only by `verify_org_m2m_token`; every existing verifier refuses them. Cross-repo drill added (§Verification Plan, drill 5); entry criterion rewritten. |
| B2 | Signing keys in the database let a writer forge tokens | Confirmed (`crypto.rs:205-208`, `233-236`; `config.rs:696-701`). Fixed by D1 and the Item 1 trust rules: stored only with `SecretBox` enabled, unsealed rows refused, decoding keys derived from the unsealed private key, no stored public key, expired rows dropped; tests `planted_plaintext_or_jwk_only_row_is_ignored` (T5, K1). Residual (status columns) stated. |
| B3 | Revocation is not immediate across instances | Confirmed. Fixed by D17 and Item 1: Postgres `LISTEN/NOTIFY` (same transaction, no dependence on optional Dragonfly), 10-second epoch poll, rate-limited unknown-`kid` reload, signer epoch check, residual windows in seconds, `two_instances_converge_after_revoke` (K2). F2 corrected: backendgo's 30-second back-off counts attempts, and refresh is lazy (a revoked key can live 5 more minutes there). |

#### Majors

| # | Finding | Resolution |
|---|---|---|
| M1 | Audit order claims (F3, F4, D11, G) are wrong | Confirmed (`audit.rs:289-298`, `330-335`). `seq` dropped: D11, F3, F4 and Alternative G rewritten, no caller moves. |
| M2 | `<n5>` backfills and indexes inside the boot migration | Confirmed; moot, because `seq` and its migration are gone. Alternative G records why a `seq` would need `-- no-transaction` and a batched job. |
| M3 | Promotion can retire the key just activated | Confirmed. Exact transaction in Item 1: advisory lock, guarded `SELECT` for a due `pending` row, then retire, activate, notify; `two_promoters_flip_once` runs the second promoter after the first commits. |
| M4 | New base64 decoder can change the `kid` | Confirmed (`keys.rs:247-286`, `main.rs:262-275` vs `398-414`). One shared seed decoder that strips whitespace and accepts padded and unpadded input; an undecodable `RSA_PRIVATE_KEY` is a boot refusal on a public bind; K1 tests. |
| M5 | `rsa_key` caller list incomplete | Confirmed. Every site listed in Item 1 and K2, with the stub-key decision for tests. |
| M6 | `/v1/*` is already a user namespace | Confirmed (`routes.rs:201-311`). D16: `/developer/v1/*`, registered explicitly, outside `route_policy.rs` and said so. |
| M7 | Shared 30-a-minute bucket | Confirmed (`routes.rs:936-939`, `main.rs:476`). Own buckets: `apikeys:` 600 a minute, `events:` 120 a minute, developer routes 600 per address and 120 per credential; T25. |
| M8 | Log-stream URL safety claims | Confirmed (`webhook.rs:133-157`, `196`). `validate_stream_url`, a `hickory-resolver` based resolver filter, no redirects; webhooks get the resolver too; T19 rewritten. |
| M9 | `retry_delay_jittered` cannot express the stream | Confirmed (`common/webhook.rs:538-564`). `stream_retry_delay`: 10 s to a 5-minute cap, never `None`; `failing` after 5 consecutive failures. |
| M10 | Step-up purposes break the convention | Confirmed (`console_guard.rs:211`, `mobile_auth.rs:133-187`). Three `ConsolePurpose` variants (`ALL` 24 to 27), `valid_step_up_purpose`, switch behaviour, Owner role (D18). |
| M11 | "Organization-admin guard" undefined | Confirmed. New scope `org:credentials:write`, `require_credential_admin`, direct seats only, platform admins list and revoke but do not create. |
| M12 | Error-shape premise wrong | Confirmed (`error.rs:3-14`). Four error schemas plus the empty body; TS error class discriminates them. |
| M13 | Org feed privacy and filter | Confirmed (`webhook.rs:227-236`, `358-368`; `audit_events.rs:127-167`). Filter by hook wire name over an allowlist of five events; ids are pseudonymous UUIDs and Q4 now says so; existing org audit routes acknowledged. |
| M14 | V1 "production process" check is circular | Confirmed (`config.rs:651-655`). Public-bind check on `DEPLOYMENT_NAME`; every production rule keys on `== production`. |
| M15 | "Test that fails first" rows | Confirmed. Characterization tests marked ‡ and proven on the parent commit with `iat`, `exp`, `jti` masked; T6 and unknown-`kid` constructed precisely; `audit_keys_for` dropped (`HookEvent::audit_keys` exists); R1 moved before M3; T13 extended. |
| M16 | `/internal` isolation test coverage | Confirmed (`middleware.rs:664-675`; the three body paths). T13 lists them; `m2m_` and `treato-api` ids reserved; the base-audience widening is gone (D10). |
| M17 | Template callers and source column | Confirmed. T2 lists `sso_handoff.rs`, `profile.rs` (`client_id = None`) and the test callers; the reader selects `custom_data`. |
| M18 | Signing keys vs the secrets walk | Confirmed (`secrets.rs:219-245`, `391-432`). `private_sealed` is TEXT; `aad_signing_key`; rotate loop paged by `kid`; same for log streams. |

#### Nits

| # | Resolution |
|---|---|
| N1 Migration numbering | Confirmed. After phase B (071-076), phase E (077+) and Wave 6, assigned at commit time; now five migrations. |
| N2 `upgrade_from_deployed.rs` | Confirmed. No edit needed; the `kid` test moves to `crates/api`. |
| N3 Wrong line hints | Confirmed. Webhook-worker spawn pattern (`main.rs:547-551`); template routes near `/admin/clients/:client_id/rotate-secret` (~741). |
| N4 20-an-hour budget | Confirmed (`organizations.rs:56`). Own counter `org_credentials:<org_id>`. |
| N5 D7 hash form | Confirmed (`jwt.rs:787-792` is hex). D7: raw 32-byte digest, BYTEA. |
| N6 Machine clients seeded from env only | Confirmed. Terms and Problem 3 say an admin can create one. |
| N7 `/introspect` on an org token | Confirmed (`introspect.rs:116-145`). Returns `m2m:<id>`, `treato-api` and the M2M issuer for `m2m_` clients. |
| N8 More hand-written code | Confirmed (`token.rs:1625`, `api_keys.rs:143-185`). Removed by K1 and M2; claim at the end of §Library choices is now true. |
| N9 D15 scope | Confirmed. Reworded to routes behind `auth_middleware`. |
| N10 `singleflight` | Partly. `origin/main` has `singleflight`, so the reviewer's working-tree read was stale. The 30-second back-off (counted on attempts) and the lazy 5-minute refresh are confirmed, and F1 (no key is ever dropped) holds. F1 and F2 rewritten with the `origin/main` lines. |

#### Decided by the founder (30 Oct 2026, through the orchestrator under delegation)

*   Emergency-revoke window: accepted. Even after F1, backendgo can trust a revoked key for up to 5
    minutes (lazy refresh). The runbook step is to restart backendgo and treato-chat after an
    emergency revoke; a shorter backendgo refresh is a later backendgo change.
*   Q4: organization feed events keep pseudonymous user UUIDs for the organization's own seats,
    stated plainly.
*   D18: signing-key and log-stream writes need the console Owner role and a step-up proof.

### Round 2 (revision 3; egm-implementation-readiness, fresh context)

Source: `/Volumes/Seagate/Code/treato/.egm/treato-auth-wave4/readiness_review_report.md`. Full
verdicts and evidence: `/Volumes/Seagate/Code/treato/.egm/treato-auth-wave4/goldfish_review_report_round2.md`.
Every finding was checked against the code. 35 findings (the report's summary says 17 Majors; it
lists 19): 34 confirmed, 1 partly (M18), 0 wrong. References below are to revision 3.

#### Blockers

| # | Finding | Resolution |
|---|---|---|
| B1 | Secrets-at-rest rotation would seal a planted plaintext signing key | Confirmed (`secrets.rs:399-403`, `crypto.rs:276-284`). Item 1 "Secrets rotation" and K5: the loop re-seals only rows already starting `v1.`, never plaintext; `secrets_status` counts non-blob rows as `untrusted`; trust rule 5; T5; test `rotate_all_never_seals_plaintext_signing_key`. |
| B2 | Reload and signer check need async I/O in a synchronous `JwtService` | Confirmed (`jwt.rs:744`; 66 call sites in 23 files). D20 and Item 1: atomically swapped snapshot, `verify_access_token` stays synchronous and returns `UnknownKid`, one async `AppState::verify_bearer` reloads (rate-limited) and retries once, request-path callers listed; the signer has no reload (the listener or poll task reloads, then publishes the epoch). |

#### Majors

| # | Finding | Resolution |
|---|---|---|
| M1 | K2 and K3 tests need later commits | Confirmed. `revoke` moves to K3's storage API; K2 seeds rows through a `#[cfg(test)]` helper; the 409 test moves to K4 and K3 tests the typed error. |
| M2 | No usable signer is undefined | Confirmed (`jwt.rs:582-590`, `main.rs:432-433`). Item 1 "No usable signer": boot refusal on a public bind, failed-reload rule with `SigningKey.NoActiveSigner`, 503 when the previous signer was revoked, no HS256 in ring mode; T26. |
| M3 | K5 walks a table E3 creates | Confirmed. K5 covers signing keys only; the log-stream walk moves to E3a. |
| M4 | K1 depends on V1 | Confirmed. V1 is built first (build order and table); `TREATO_ALLOW_INSECURE` does not bypass the undecodable-key refusal. |
| M5 | Production hold on revocation is procedural | Confirmed. D19: `409 revocation_not_enabled` on production until `SIGNING_KEY_REVOKE_ENABLED=1`, a stated exception to "no flags"; rotation needs only the dev drill. |
| M6 | Rollback of `<n1>` after a rotation not executable | Confirmed. "Rollback after a rotation" in §Data model: valid before the first production rotation; after one, roll forward, or revert with the seed key and accept up to one access-token lifetime of 401s (refresh tokens survive). No export path is built. |
| M7 | Org step-up deferred to phase B | Confirmed (`passkey.rs:215`, `mobile_auth.rs:130`). Item 3 "Step-up": `console_guard::spend_purpose`, not anchored, switched off by `console_step_up_required = false`, same purpose for credentials. |
| M8 | Machine-credential format undefined; lockout is a DoS | Confirmed. `tsm_<live\|dev>_<cred_id>.<secret>`, lookup by id and client, `hint` is the last 4 characters; counter keyed by client and address. |
| M9 | DDL underspecified | Confirmed (migration 026 lines 105-139: `advertiser_org` has no `admin`). Full DDL and seed SQL for `<n1>` to `<n5>` in §Data model, including the registry seed and the role-scope attach. |
| M10 | R1 breaks the boot check; walk has no assertion | Confirmed (`route_policy.rs:409-421`). `RouteClass`, `verify_declared` filters on `Protected`, per-class expectations for the walk, fixed UUID for path parameters. |
| M11 | `developer_middleware` has no route to test | Confirmed. Moves to E2a with a test-only route; the `tsk_` rule classifies the bearer, with no fallback. |
| M12 | Feed start and cursor encoding undefined | Confirmed. Oldest retained row; window end encoded with the largest UUID, window inclusive; the floor is the `audit_log` retention class. |
| M13 | Sink wire formats deferred | Confirmed. Datadog, Splunk HEC and `https` are specified in Item 4 (URL, headers, body, columns); the `https` sink signs with the webhook signature only and sends no bearer. E3c verifies against vendor docs. |
| M14 | URL safety not buildable | Confirmed (`webhook.rs:165,173,193-199`). One `forbidden_ip` with the full list, used by validation, resolver and a send-time literal check; `.no_proxy()`; fatal client-build failure; tests. |
| M15 | `bin/openapi` cannot compile | Confirmed (`treato-api` has no library target; `src/bin` is an empty directory). A `#[test]` builds the document and compares it with the committed file, rewriting it when `UPDATE_OPENAPI=1`; no `lib.rs` refactor; the document comes from annotations. |
| M16 | O2's app-called constant cannot be derived | Confirmed (the audit section 1 lists globs). `APP_CALLED_PREFIXES` is enumerated in Item 5. |
| M17 | Bad "fails first" rows | Confirmed. Duplicates removed; `verify_access_token_refuses_m2m_issuer` marked ‡; O1 gets a test that fails today and `documented_paths_are_registered` moves to O2; fixtures and HTTP surfaces named for the ‡ rows; `custom_cannot_shadow_roles` is a normal test. |
| M18 | Audit keys missing and not registered | Partly. The five `MachineApp.*` keys and the other Wave 4 keys are named, and the file lists gain `common/src/audit.rs` and `common/src/webhook.rs`. Wrong detail: `record_event` checks only the key's format (`audit_key::is_valid`, `audit.rs:550`), not a registry. The real constraint is the test `every_audit_key_maps_or_is_listed_as_unmapped` over `key::ALL`, which fails until each new key is added to `ALL` and to `UNMAPPED_AUDIT_KEYS`. |
| M19 | K1 changes the Basic-auth decoder without a test | Confirmed (`token.rs:1625`, `1575`). `GeneralPurpose` with `DecodePaddingMode::Indifferent`; test `basic_auth_unpadded_still_accepted`. |

#### Nits

| # | Resolution |
|---|---|
| N1 Build order vs table | Confirmed. One order: V1, K1-K6, R1, E1, T, M, E2, E3, E4, O, D1; the table matches. |
| N2 Test name and JWK-only row | Confirmed. One name, `planted_unsealed_row_is_ignored`; the row is "active with NULL `private_sealed`". |
| N3 Health lifetime | Confirmed (`mobile_auth.rs:6`, `jwt.rs:610`). D3 adds `HEALTH_ACCESS_TTL_SECS`. |
| N4 Marker when unset | Confirmed. Unset means `dev`. |
| N5 `<issuer>/m2m` and `azp` | Confirmed. `issuer.trim_end_matches('/') + "/m2m"`; `OrgM2mClaims`. |
| N6 Limiter sizes | Confirmed (`directory_rate_limit_middleware` shares the 30-a-minute limiter). New limiter instances on `AppState`, sizes stated. |
| N7 `Sidebar.tsx` | Confirmed (`web/src/components/Sidebar.tsx`). Added to K6, V1, M4, E4. |
| N8 Dangling fragment, `token_stale` | Confirmed (program design line 662: header `X-Treato-Client`). Reworded; O3 tests against a stub. |
| N9 Numbering rule | Confirmed. Only the commit-time rule remains. |
| N10 Log-stream `test` route and Owner entries | Confirmed. `test` needs Owner; the log-stream role entries move to E3d. |
| N11 Fit order and "only for an app that has one" | Confirmed. Metadata first, then `custom`; every mint with a client id does one primary-key lookup, no cache. |
| N12 Archive handler, suspended, direct scopes | Confirmed (`sso.rs:448`, `storage/organizations.rs:626`, `1644`; migration 026 allows `suspended`). Archive disables in its transaction; suspended organizations are refused at use; `direct_scopes` added. |
| N13 Claim budget | Confirmed. Stated; M1 measures it. |
| N14 Scope retirement; commit size | Confirmed. Retirement intersects at use time; M3 splits into M3a and M3b, E2 into E2a and E2b, E3 into E3a to E3d. |

#### Left open for the founder

*   Whether `SECRETS_MASTER_KEYS` is set on DEV and production (not checked here). Without it keys
    stay in single-key mode and rotation answers `409`.
*   When to set `SIGNING_KEY_REVOKE_ENABLED=1` on production: after F1 is deployed in backendgo.

--------------------------------------------------------------------------------

*Drafted with EGM*
