# Console access: a cookie session for the console, and console team roles

*   **Author:** Claude Code (EGM draft), for the Treato founders
*   **Status:** Phase 1 approved by the founder (28 Oct: "push it and continue"); Phase 2 deferred
*   **Date:** 2026-10-28
*   **Reviews:** Goldfish zoom-out and comprehension reports are resolved in
    `.egm/treato-auth-console-access/goldfish_review_report.md` (outside this repository, in the
    Treato workspace). This version is the resolved text.

--------------------------------------------------------------------------------

## Terms

*   **Console**: the admin part of the Treato ID web app (`/dashboard`, the `/admin/*` API).
*   **Console route**: any route behind `admin_middleware`, which is `/admin/*`, `/clients*` and
    `/metrics`. **Platform-admin power** is the extra right an administrator has on the
    organization routes (`/organizations/*`, `/sso/*` management) without being a member.
*   **Browser session**: a row in `sessions` that a browser holds through the cookie in §3.
*   **Lifetime class**: `SessionLifetime::for_client(session.client_id)`, either web (1 h idle,
    24 h absolute) or native (30 d idle, 90 d absolute), decision D5 in
    `docs/designs/identity-authorization-program.md`.
*   **Step-up**: a one-use proof, minted by `POST /account/step-up`, bound to the user, the session
    and one purpose, sent as `X-Treato-Step-Up` before a destructive action
    (`docs/ADMIN_CONSOLE_SECURITY.md`).
*   **Owner**: stored `users.role = super_admin`. **Admin**: stored `admin`.
*   **backendgo**: the Go backend behind the Treato apps. **BFF**: a web app's own server that
    holds tokens for the browser (the website and Clinic OS do).
*   **Issuer origin**: `scheme://host[:port]` derived from `jwt.issuer` (see §4).
*   **C1**: the 26 Oct 2026 audit finding that a website proxy path can send a user's bearer
    token to another host.

## Overview

This design makes console access depend on a browser session that only the Treato ID web app can
hold, instead of on any access token an administrator owns. It was first drafted together with four
console team roles; the review split the two. It now has two phases:

*   **Phase 1 (approved, built first).** The cookie session; console routes refuse bearer tokens;
    a same-origin check replaces the unused CSRF code; the LDAP group no longer makes anyone a
    console administrator; impersonation stops honouring `user_global_roles`; changing a console
    role needs a step-up proof. The two existing levels stay: Admin and Owner.
*   **Phase 2 (built, not deployed).** The Support and Read-only roles, with the permissions
    table, the web role picker and the last-owner rule. Designed in
    `docs/designs/console-team-roles-and-custom-roles.md` (Part A); see "Phase 2" below.

In short:

1.  The console role stays in `users.role`. It never enters `user_global_roles`, access tokens or
    OpenFGA.
2.  The Treato ID web app (console and account pages, one app) stops keeping tokens in
    `localStorage`. The Rust server, which already serves the app from `static/` on the API's
    origin, issues an opaque `__Host-` cookie that names a row in the existing `sessions` table.
3.  Console power is proven only by that cookie session, not by any access token an administrator
    holds in another app.

## The Problem

What is wrong today, from source on local `main` (28 Oct 2026):

*   **Any token for an admin's account is a console key.** `admin_middleware`
    (`crates/api/src/middleware.rs`) accepts any valid access token whose user has
    `users.role` admin or super_admin. The founder's access token held by the
    website BFF, Clinic OS or the doctor app opens `/admin/*` just as the
    console's own token does. The audit of 26 Oct (C1) found a website proxy
    path that can send a user's bearer token to another host. For an
    administrator, that leak would hand over the console.
*   **The console keeps tokens in `localStorage`.** `web/src/lib/api.ts`
    `setTokens` writes the access and refresh tokens there. Any script that
    runs on the auth origin can read them and use them from anywhere, for the
    full session lifetime (1 h idle, 24 h absolute). The refresh token also
    opens backendgo as that user, since backendgo does not check the audience
    on ordinary routes.
*   **The CSRF code is dead.** `crates/api/src/csrf.rs` (double-submit token)
    is never layered on a route. `security.csrf_protection` defaults to `true`
    and does nothing except log a warning when false. Nothing is exposed today
    only because no route authenticates by cookie. A cookie session without a
    working CSRF defence would open the console to cross-site request forgery.
*   **Platform roles leak into console checks.** `impersonate_user`
    (`handlers/impersonate.rs`) accepts a `user_global_roles` row of `admin` or
    `super_admin` as the right to impersonate. The founder decided on 28 Oct
    2026 that a Treato ID dashboard admin is not a backendgo platform admin,
    and that `admin_staff` (copied into `user_global_roles` by W6.2b) is the
    platform source. After W6.2b, a backendgo platform admin who also holds a
    console role would pass the impersonation check by the wrong store.
*   **An outside directory can grant console power.** LDAP provisioning
    (`handlers/login.rs`, around line 2121) sets `users.role = Admin` when the
    directory group says `admin`.

The proposal: one server-side session per browser, carried by an `HttpOnly`
cookie the page cannot read; console routes that accept only that session; and a same-origin
check on every cookie request in place of the dead CSRF code. Support and Read-only roles, which
the first draft also proposed, are Phase 2 (below).

## Goals (Phase 1)

*   No token is stored in browser storage by the Treato ID web app. After sign-in the page never
    holds a refresh token. It holds an access token only for the single call that converts it
    into a cookie.
*   Console routes (`/admin/*`, `/clients*`, `/metrics`), and platform-admin power on the
    organization routes, accept the console cookie session only. A bearer token is refused there
    from the first release.
*   Every cookie-authenticated request passes a same-origin check. A request from another origin,
    including another `treatoapp.com` subdomain, cannot use the cookie.
*   Signing out, "sign out everywhere", suspension and admin session revocation end a cookie
    session at once, through the existing `sessions` row.
*   Admins already signed in are moved to the cookie on their next page load, once. The two
    current super admins keep full access with no data change.
*   One role check per console request, in one place, failing closed.

## Non-Goals (Phase 1)

*   **Mobile apps, the website and Clinic OS BFFs.** They keep bearer tokens.
    Their endpoints do not change shape.
*   **An OIDC single sign-on session at `/authorize`** (Wave 5 item 2).
    `/authorize` ignores the new cookie until that design decides otherwise.
*   **A custom roles and permissions editor** for organizations (a separate
    Wave 2 design). Console roles are fixed; they are not editable data.
*   **backendgo platform roles.** `admin_staff`, `user_global_roles` and
    `PUT /admin/users/:id/global-roles` are untouched (28 Oct decision).
*   **Auditing console reads.** Only writes are audited today. This stays so;
    see Future Improvements.
*   **Support and Read-only roles, and a role permissions table.** Phase 2.
*   **Hosted pages for Health** (`health_step_up`, `health_passkey`). They keep
    their own token handoff.

## Open Questions

Founder decisions, answered. Phase 1 was approved on 28 Oct 2026 ("push it and continue").

*   **Q1. Do console routes refuse bearer tokens entirely?** *Decided: yes, from the first
    release, with no switch.* The earlier plan had a 24 h window behind `CONSOLE_BEARER_ACCEPTED`.
    It protected only two administrators' old tabs, cost a second release, and its rollback would
    have turned the main fix off. It is removed. Rollback means redeploying the previous image.
    The callers found by search (backendgo `origin/main` `75495b37`, the web apps, and the
    repository's own docs) are:
    *   `docs/compliance/incident-runbook.md`, which sends an admin bearer to `/admin/audit/*`,
        `/admin/security/events`, `/admin/webhooks`, `/admin/secrets/status`, `/admin/incidents`
        and `/metrics`. It is rewritten in this change (see "Incident runbook").
    *   `treato-admin-mobile`: its `/api/admin/*` calls go to backendgo, not to treato-auth's
        `/admin/*`. It signs in with `client_id = treato-admin-mobile`, a native-class client, and
        its sessions (30 d idle, 90 d absolute) are not affected: `POST /web/session` refuses the
        native class, and nothing it calls is a console route. The claim "every old session has
        passed its deadline" is therefore limited to web-class sessions, and is not needed now.
*   **Q2. May the support role impersonate?** *Phase 2.* No. Owners only, as today.
*   **Q3. Does the console get a shorter session than other web apps?** *No.* Keep D5's web class.
    Destructive actions already need step-up. A separate class would split one web app into two
    lifetimes.

Engineering checks, done:

*   `/metrics`: nothing in the repository, the Dockerfile or the deploy files scrapes it. The
    bearer exception is dropped; `/metrics` takes the cookie like every console route. If a
    machine scraper appears, put it behind `service_middleware` with a scope
    (`middleware.rs`, as the `/internal/*` routes do), not behind a user token.
*   Migration number: `060` (local `main` and `origin/main` agree; the highest applied is 059).
    Numbers 052 and 054-056 are absent in this checkout; the number is checked again at commit.
*   The deployments serve the web app only from the issuer origin (the Rust server serves
    `static/` and the API on one port). The same-origin check depends on it; see "Deploy-time
    checks".

## Critical User Journeys (CUJs)

### CUJ 1: An administrator signs in to the console

*   **Given**: An account with `users.role = admin` and a TOTP app, no session in this browser.
*   **When**: They sign in on the hosted page with no OAuth client waiting.
*   **Then**: The page sends the new token pair once to `POST /web/session`. The response sets
    `__Host-treato_session` (HttpOnly, Secure, SameSite=Strict, Path=/). The sign-in refresh token
    is recorded as spent. The page reloads to `/dashboard`. `localStorage` holds no token. Every
    console call carries the cookie, never an `Authorization` header.

### CUJ 2: A forged request from another origin

*   **Given**: An owner is signed in. A page on `https://treatoapp.com` (or any other origin,
    same-site or not) runs script.
*   **When**: The script calls
    `fetch('https://auth.treatoapp.com/admin/users/X', {method: 'DELETE', credentials: 'include'})`.
*   **Then**: The browser attaches the cookie (same-site, so SameSite does not stop it), and CORS
    lets the request through for registered client origins. The server sees
    `Origin: https://treatoapp.com`, which is not the issuer origin, and answers
    `403 {"error":"origin_refused"}` before it reads the session. No proof is spent and nothing is
    deleted.

### CUJ 3: An admin who was signed in before the deploy

*   **Given**: An admin's tab holds `access_token` and `refresh_token` in `localStorage` from the
    previous release.
*   **When**: They load any page after the deploy.
*   **Then**: Before rendering, the app posts the stored pair to `POST /web/session`, then deletes
    both keys whatever the answer. If the access token is still valid they continue without
    signing in. If not, they sign in once. (Amended 29 Oct 2026: the server no longer accepts
    `migrate: true` without a valid access token; the cookie session was never deployed with it.) **A tab that is still running the old
    bundle is signed out once and accepted as such:** it keeps its access token in memory, its
    next `/refresh` presents the refresh token the exchange spent, and reuse detection revokes the
    browser session (`ReuseDetected`). The administrator signs in again. Nobody is locked out.

### CUJ 4: Bearer on a console route

*   **Given**: A valid access token of an administrator, held by another app or a script.
*   **When**: It calls `GET /admin/users` with `Authorization: Bearer ...`.
*   **Then**: `401 {"error":"console_session_required"}`. The cookie, if the request carries one,
    is not consulted.

### CUJ 5: An owner changes a console role

*   **Given**: An owner with an open console tab.
*   **When**: They set a user's role in the console.
*   **Then**: The confirm dialog asks for a step-up proof (`console_role_change`), which is spent
    once with the request. Without the proof: `403 {"error":"step_up_required"}` and nothing
    changes. The change is audited with the old and new role.

## Technical Plan (Architecture)

### 1. What a request must prove

A console request proves two things: **who is calling, through which session** (a live `sessions`
row, found from the cookie), and **what they may do in the console** (`users.role`, read from the
account row on every request).

```text
browser (issuer origin)                        treato-auth (one Axum app)
-----------------------                        ------------------------------------------
GET /dashboard  ──────────────────────────────▶ static/index.html (no auth)
fetch /admin/users  (cookie only)  ───────────▶ admin_middleware (the order is in §2)
fetch /profile      (cookie only)  ───────────▶ auth_middleware: Authorization header ? bearer path
                                                                  : cookie path (same checks, §3)
```

### 2. The order of checks on a console route (stated once)

`admin_middleware` runs these steps in this order. The first that fails answers; later steps do not
run.

| # | Step | Failure |
|---|---|---|
| 1 | **No `Authorization` header of any scheme** (`Bearer`, `Basic`, anything). | `401 {"error":"console_session_required"}`. The cookie is not consulted. |
| 2 | **Cookie present** | `401` (no cookie) |
| 3 | **Same-origin check** (§4), only once a cookie is about to be used | `403 {"error":"origin_refused"}` |
| 4 | **Session found**: the cookie's hash names a `sessions` row. **Session live**: not revoked, `expires_at` in the future, within the absolute deadline | `401` |
| 5 | **Account state**: the user exists and is not deleted | `401` |
| 6 | **Suspended** | `403 {"error":"account_suspended"}` (a suspension also revokes sessions, so step 4 normally answers first) |
| 7 | **Console role**: `required_console_role(method, matched_path) <= user.console_role()` | `403 {"error":"console_role_required"}` |
| 8 | **Admin MFA** (`admin_mfa_required`): a factor enrolled, and used at this session's sign-in (its stored `amr`; amended 29 Oct 2026) | `403 {"error":"admin_mfa_required"}`, or `403 {"error":"admin_mfa_sign_in_required"}` when the sign-in did not use it |
| 9 | **Step-up** (route layer `step_up_layer!`, unchanged) | `403 {"error":"step_up_required"}` |

The role (step 7) runs before step 9, so a refused caller never spends a proof.

**The role check is one function.** `required_console_role(method, matched_path)` in
`console_guard.rs` is the only source. `matched_path` is Axum's `MatchedPath` (the route template,
for example `/admin/users/:id`), never the raw URI. The table is a `const`; a route with no
`MatchedPath` is refused (`403 console_role_required`, fail closed). In Phase 1:

| Console role needed | Routes |
|---|---|
| Owner | `PUT /admin/users/:id/role`, `DELETE /admin/users/:id`, `POST /admin/impersonate/:user_id` (today's super-admin-only set) |
| Admin | every other console route (the fail-closed default) |

The handlers keep their own target-based rules (an admin may not act on an owner,
`admin_users.rs`). Those are about the target, not the route.

**`User::is_admin()` and `is_super_admin()` are removed.** Each call site now writes
`user.console_role() >= Some(ConsoleRole::X)` (with `ConsoleRole` an ordered enum, Admin < Owner),
so the compiler makes every site choose a minimum. The sites and their minimum:

| Site | Minimum |
|---|---|
| `middleware.rs` `admin_middleware` | step 7 above (per route) |
| `console_guard.rs` platform-admin power on organization routes | Admin, and a browser session |
| `impersonate.rs` target guard (line ~123): refuse a target who holds any console role | any console role |
| `impersonate.rs` actor check (line ~279) | Owner |
| `admin.rs` role update, user delete, suspend target guard | Owner (as today) |
| `admin_users.rs` target guard (~182): a non-owner may not act on a console member | target any role, actor Owner |
| `admin_users.rs` create user (~457) | Admin |

**Who grants roles.** Only owners, through `PUT /admin/users/:id/role`, and now with a
`console_role_change` step-up proof. The LDAP group-to-admin mapping in `login.rs` is removed:
LDAP-provisioned accounts start as `user`. No migration, script or machine route grants a console
role.

**Not `user_global_roles`.** That table feeds the `global_roles` claim in every access token and,
through the `authz_dirty_global_role` trigger, writes `platform:treato#<role>` tuples to OpenFGA.
A console role stored there would become backendgo platform power, which the 28 Oct decision
rules out. `users.role` is not emitted in any token, so it is already the console's private
store. (This supersedes one sentence of the identity program design §7.3, which said
`users.role` is derived from `user_global_roles`.)

**Impersonation check.** `impersonate_user` removes only the **actor** branch that honoured a
`user_global_roles` row of `admin` or `super_admin` (`impersonate.rs` ~245-287). The actor must be
an Owner by `users.role`. The **target guard** (~119-135), which refuses a target who is a console
administrator or a global admin, stays: an impersonation never reaches an administrator.

**Org routes.** `is_platform_admin_with_mfa` becomes `console_power(state, user)`: true only for a
request authenticated by a browser session, for a user with the Admin console role and, while the
MFA rule is on, a second factor. A bearer caller on those routes keeps their ordinary organization
rights only. The credential reaches the guard without changing about thirty handler signatures
through a task-local set by `auth_middleware` around the handler, which reads `false` when unset
(fail closed). The same fact is in the request as the `Credential` extension.

### 3. The browser session

**One session table.** A browser session is an ordinary `sessions` row with one new column set:
`browser_secret_hash`, the SHA-256 of the cookie's secret (`JwtService::hash_refresh_token`, as
refresh tokens are hashed today). Listing, "sign out everywhere", admin revocation, suspension,
deletion cascade and the idle and absolute lifetimes (D5, migration 044) apply unchanged, because
they act on the row.

**The cookie.**

| Attribute | Value | Why |
|---|---|---|
| Name | `__Host-treato_session` | The `__Host-` prefix makes the browser refuse the cookie unless it is `Secure`, `Path=/` and has no `Domain`. A sibling subdomain cannot plant or overwrite it. |
| Value | 32 bytes from the OS random generator, base64url | Opaque. The server keeps only its hash. |
| `HttpOnly` | yes | Script cannot read it. |
| `Secure` | **always**, whatever the issuer scheme | Required by `__Host-`. |
| `SameSite` | `Strict` | Not sent on a cross-site request. The app's HTML needs no auth, so a link from email still opens the page, and the page's own calls carry the cookie. |
| `Path` | `/` | Required by `__Host-`. |
| `Domain` | none | Host-only. |
| `Max-Age` | seconds until the session's absolute deadline | The browser drops it when the server would refuse it anyway. |

**One cookie helper module.** `crates/api/src/cookies.rs` holds `cookie_value`, `with_cookie` and
the `Set-Cookie` builders. It replaces the two copies in `upstream.rs` and `sso.rs`. The existing
`secure_cookies` (Secure only for an `https` issuer) stays for those two flows, which are not
`__Host-` cookies; the browser-session cookie does not use it.

**Lifetime.** The lifetime class (web) decides: 1 h idle, 24 h absolute. A cookie request moves the
idle deadline with `Session::refreshed_expiry`, capped by the absolute deadline. The write is
conditional (`last_used` older than 60 s), so a busy page does not write on every call. A session
whose `refreshed_expiry` is `None` is refused.

**No rolling rotation.** The secret is created once, at the exchange.

**Creating it: `POST /web/session`.**

```text
POST /web/session
  body: { "refresh_token": "...", "access_token": "..." }
  middleware: strict rate limit (on top of the public limiter); same-origin check (§4)
  one transaction, row lock (as SessionStore::rotate_refresh does):
    - find the session by SHA-256(refresh_token), live, not revoked, not already a browser
      session, created by the hosted Treato ID sign-in (client_id none or treato-sso)
    - record the refresh token in session_refresh_spent
    - replace refresh_token_hash with the hash of a discarded random value
    - set browser_secret_hash and the stored assurance (amr, acr, auth_time)
  204 + Set-Cookie
  401 {"error":"invalid_session"}: unknown, spent, revoked or expired token, a session of any
      other client (an app's, a BFF's, a third party's), or an access_token that is missing,
      does not verify or whose sid is not this session
  403 {"error":"origin_refused"}
```

Rules that must hold:

*   **Single use, and a replay revokes.** A refresh token found in `session_refresh_spent`
    (the sign-in token already exchanged, or already rotated by `/refresh`) revokes its session
    (its family when it has one) and answers `401`. Two concurrent exchanges of one token: exactly
    one succeeds; the other finds the token spent and revokes the winner. The web app therefore
    keeps one exchange in flight.
*   **`access_token` is required**, and must verify with its `sid` equal to the session. (The
    `"migrate": true` exception was removed on 29 Oct 2026; it stored a session with no `amr`.)
*   **Only the hosted sign-in's sessions convert** (`treato_common::is_hosted_sign_in_client`):
    `client_id` none (the hosted pages sign in with no client when no OAuth client is waiting) or
    `treato-sso` (the hosted SSO landing). The website's and Clinic OS's BFF sessions, native
    sessions and every third-party client's are refused, including the hosted page's own OAuth
    sign-in for a third-party client: its consent page uses that sign-in's access token as a
    bearer, held in memory, not a cookie.
*   **Stored assurance, and a null.** `amr`, `acr` and `auth_time` are copied into the session so
    `switch-org`, consent and the console's admin MFA rule can read them. A session without them
    yields an empty `amr`, no `acr` and no `auth_time` in the request claims.
    Every consumer then fails closed: `require_org_mfa` refuses (the user signs in again to enter
    an MFA-required organization), and `urn:treato:strong` is not claimed. A present but invalid
    `access_token` is `401 invalid_session` and the session is not touched.
*   **Fixation.** A valid browser cookie for another session on the same exchange revokes that
    session.
*   **Impersonation tokens never become cookies**: they carry no refresh token and no `sid`.

**Ending it: `DELETE /web/session`.** Two rules. (1) It passes the same-origin check (§4).
(2) With a live cookie it revokes the row; with none, or an unknown one, it still answers
`204`. Either way it sets `__Host-treato_session=; Max-Age=0`.

**Request claims on the cookie path (full mapping).** Handlers read a `Claims` extension. The
cookie path builds one value per request from the session row and the account. It is never signed
and never leaves the server.

| `Claims` field | Cookie path value |
|---|---|
| `sub` | user id |
| `email`, `name`, `phone`, `phone_verified` | from the account row |
| `iss` | issuer; `aud`: `[issuer]` |
| `iat`, `exp` | now; the session's `expires_at` |
| `sid` | session id |
| `amr`, `acr`, `auth_time` | stored on the session (empty / none when null) |
| `org_id` | `sessions.org_id` |
| `roles`, `treato`, `scope`, `jti`, `act`, `impersonator_id` | none |

A unit test pins this mapping; a grep check in the same test module lists the `Claims` fields the
handlers behind `auth_middleware` read (`sid`, `amr`, `acr`, `auth_time`, `act`,
`impersonator_id`, `sub`) and fails when a handler starts reading an omitted one.

**`auth_middleware` on the cookie path.** The bearer branch is unchanged. With no `Authorization`
header, the cookie branch runs the same checks, in this order, and then the same tail:

| Check | Runs on the cookie path? |
|---|---|
| Same-origin check (§4) | yes (cookie only) |
| Enrolment-token branch (`mfa_policy::is_enrollment_route`) | no: bearer only |
| Session live, owned by the user | yes (the cookie lookup) |
| User exists, not deleted; suspended answers `403 account_suspended` | yes |
| Impersonation checks (`act`, `impersonation_safe`) | not applicable: a browser session is never an impersonation |
| Inactivity-erasure cancel (`users.erasure_pending`) | yes: the person is using the account |
| Email-verification enforcement (`require_email_verification`) | yes |
| Session binding (`enforce_session_binding`, `X-Device-Fingerprint`) | yes, unchanged: a missing header is `401` when the setting is on |

**Which routes take the cookie.** Every route behind `auth_middleware` and `admin_middleware`,
and `POST /device/authorize` (which resolves its credential itself). `/token`, `/refresh`,
`/authorize`, `/authorize/consent` and `/userinfo`: `/authorize/consent` is behind
`auth_middleware` and so takes the cookie; `/authorize`, `/token`, `/refresh`, `/userinfo`,
`/internal/*` and every public route ignore it. Account routes keep accepting bearer, because
mobile apps and the website use them.

### 4. CSRF defence on the same origin

The API and the app share one origin, so the server can require that cookie-authenticated
requests come from that origin. **The origin table** applies to every request that would be
authenticated by the cookie (console routes, account routes with no `Authorization` header) and to
`POST` and `DELETE /web/session`, which are checked even though they carry no valid cookie yet
(this stops login CSRF: an attacker planting their own session in a victim's browser).

`safe` means `GET` or `HEAD`. A request is refused (`403 {"error":"origin_refused"}`) when any row
says so:

| `Origin` | `Sec-Fetch-Site` | Method | Result |
|---|---|---|---|
| equals the issuer origin | absent or `same-origin` | any | allowed |
| equals the issuer origin | `none`, `same-site`, `cross-site` | any | refused |
| present, not equal | any | any | refused |
| absent | absent or `same-origin` | safe | allowed |
| absent | absent or `same-origin` | not safe | refused |
| absent | `none` | safe | allowed (typed address, bookmark) |
| absent | `none` | not safe | refused |
| absent | `same-site`, `cross-site` | any | refused |

`OPTIONS` is never authenticated, so the table does not apply to it. A bearer-authenticated
request never reaches this table (the cookie is not consulted), so a foreign `Origin` does not
affect bearer clients. `curl` with a copied cookie works for a safe request, and for others with
`-H "Origin: $AUTH"` (see the runbook).

**The issuer origin.** From `jwt.issuer`: parse as a URL; the scheme must be `http` or `https` and
there must be a host with no path other than `/`, no query and no userinfo; lowercase the scheme
and host; omit the default port (80 for `http`, 443 for `https`); render
`scheme://host[:port]`. Compare it to `Origin` as an exact string (after lowercasing `Origin`'s
scheme and host the same way). **The server refuses to start when the issuer does not parse like
this**, and logs the origin at startup.

`SameSite=Strict` does not cover this alone. `treatoapp.com`, `clinic.treatoapp.com` and
`devauth.treatoapp.com` are the same site as `auth.treatoapp.com`, so script on any of them would
send the cookie, and CORS allows credentials for every registered client origin, so it could read
the answers. The origin check closes both. `crates/api/src/csrf.rs`, the `/csrf/token` route and
the `csrf_protection` setting are deleted (the key is still tolerated in existing config files).
There is no switch to turn the check off.

### 5. Step-up with cookies

Unchanged in substance. `POST /account/step-up` mints a proof bound to the user, the session and
one purpose, for 5 minutes, spent once. Under the cookie, the session is the browser session row,
whose id is the request's `sid`. The proof still travels in the `X-Treato-Step-Up` header. The
minting call is a cookie `POST` and passes the origin check. Added purpose:
`console_role_change` (`ConsolePurpose::RoleChange`, `ALL`, `valid_step_up_purpose`, the web's
`StepUpPurpose`), required on `PUT /admin/users/:id/role`. Admin MFA is unchanged and still read
from the account on every request.

### 6. Impersonation

The console session never takes on another identity. An owner who starts an impersonation receives
a bearer token for the target, shown once in the dialog, as today. That token has no `sid` and no
refresh token, so `POST /web/session` cannot turn it into a cookie; it is refused on every console
route (step 1: it is a bearer); it is limited to read-only actions elsewhere (existing allowlist)
and ends when the impersonation session ends. Ending or revoking it uses the owner's cookie session
plus a `console_impersonation_end` proof. Accepted residual: the token is visible to script on the
page while the dialog shows it (read-only, 60 minutes at most, owners only).

### 7. The web app

The account pages move too: console and account pages are one React app with one sign-in. If only
the console moved, the same admin's tokens would stay in `localStorage` for the account pages.

| Page or flow | Today | After |
|---|---|---|
| Sign-in to the account or console (no OAuth client) | `setTokens` | `POST /web/session`, then full reload |
| Sign-in for another app (OAuth, no consent needed) | Tokens in memory, redirect with code | Unchanged |
| OAuth sign-in that needs consent | `setTokens`, then `/authorize/consent` | Access token in memory, in-app navigation to `/authorize/consent`, which posts with `Authorization: Bearer` (amended 29 Oct 2026: a third-party client's session never becomes a cookie) |
| Mandatory MFA enrolment, silent passkey enrolment at sign-in | Short-lived bearer in memory | Unchanged |
| Register, magic link, SSO landing (`/account`, `treato-sso` client) | `setTokens` | `POST /web/session` |
| Device page | Bearer from `localStorage` | Cookie; `/device/authorize` accepts it |
| `authedFetch` | Bearer, refresh on 401 | No `Authorization` header, `credentials: 'same-origin'`; a 401 means signed out |
| Organization switch | New access token stored | `POST /switch-org` stores `org_id` and `org_type` on the session row and returns `{active_org}` with no token to a cookie request |
| Tenants list (`tenantsFromToken` decodes the JWT) | Read from the stored token | Additive fields on `GET /profile` (below), read by an async call |
| Sign-out | `/logout` with the refresh token | `DELETE /web/session` |

**`GET /profile` additions** (additive, every existing field unchanged):
`"tenants": [ {"id","kind","slug","roles","scopes"} ]` (the same objects as the access token's
`treato.tenants`, at most 20), `"tenants_truncated": bool` and `"active_org": {"id","org_type",
"role","permissions"} | absent`, built by the same `build_treato_claims` as the token, for the session's
`org_id`. The fields are emitted only for a browser-session request; a bearer request's `/profile` is
unchanged.

**`POST /switch-org` for a cookie request**: membership and the organization's MFA requirement are
checked as for a bearer (`403 not a member`; `403 mfa_required` when `amr` lacks a second factor);
the session row's `org_id` and `org_type` are set; the answer is `200 {"active_org":
{"org_id","org_type","role","permissions"}}` with no `access_token`. A bearer request is
unchanged.

The hosted sign-in pages keep their API calls (identify, OTP, password, passkey, SSO start), which
do not authenticate by cookie. The only change is the call that used to store tokens.

**Local development.** `npm run dev` (Vite on `localhost:5173`, proxying to `:3005`) is
**unsupported for signed-in pages**: the origin is not the issuer origin and `__Host-` needs a
secure context. Use `vite build` into `static/` served by the Rust server over its own origin
(set `jwt.issuer` to that origin), or the mock harness in `web/scripts` for screenshots.

### 8. Threat model

| Threat | Today | After | Residual |
|---|---|---|---|
| **XSS on the auth origin** | Script reads both tokens from `localStorage`, uses them anywhere for up to 24 h, including at backendgo | Script cannot read the cookie. It can act through the victim's open page while it is open. Destructive actions need a second-factor proof it cannot produce. | Non-destructive writes and reads during the attack. The CSP remains the main control. |
| **Sign-in-time XSS** | Same | The pair exists in memory for one call. The refresh token is spent; a replay revokes the session. The access token is valid for up to 15 min. | Up to 15 min of bearer use, which cannot reach the console. A script on the sign-in page could capture the password, as today. |
| **CSRF from another site** | No cookie auth | `SameSite=Strict`, plus the origin table on every cookie request | None known |
| **CSRF or reads from a sibling subdomain** | None | The origin table | None known |
| **Session fixation** | None | The secret is generated at the exchange; `__Host-` stops a subdomain planting a cookie; an exchange revokes an older browser session | None known |
| **Stolen cookie** | Stolen tokens work anywhere | Works until sign-out, revocation, 1 h idle or 24 h absolute. Destructive actions need the second factor. | Reads and non-destructive writes. Device binding is a future improvement. |
| **An admin's token leaked from another app** | Opens the console | Refused on console routes (step 1). It does not unlock platform-admin power on organization routes either. A token's `aud` is not a fix: every directly issued token has `aud = issuer` and `app_source` is set by the client, so no claim distinguishes the console's token from the website's. | None for the console. The token still works in its own app. |
| **Platform role reaching the console** | `impersonate_user` honours `user_global_roles` | The actor check reads `users.role` only | None |
| **Directory grants console power** | LDAP `admin` group sets `Admin` | Removed | None |
| **Rogue owner** | Super admin can do anything | Same, plus step-up on role changes | Two owners can act against each other. Audit is the control. |

### 9. Rollout and rollback

One deploy changes the server and the web bundle together (the bundle is built into `static/` in
the same image).

*   **The deploy.** Server: migration 060 (new `sessions` columns), the cookie and origin code,
    `POST` and `DELETE /web/session`, bearer refused on console routes, the `console_role_change`
    step-up, LDAP mapping removed, impersonation actor branch removed. Web: cookie only, with the
    one-time `localStorage` migration.
*   **Effect on people.** Admins signed in before the deploy move to the cookie on their next page
    load (CUJ 3). A tab on the old bundle is signed out once. Account pages keep accepting bearer,
    so no other app changes.
*   **Rollback: redeploy the previous image.** The old bundle finds no tokens in `localStorage`
    (already moved), so each admin signs in once: one sign-in, not a lockout. The new columns stay
    and old code ignores them. A browser session's `refresh_token_hash` is a discarded value, so no
    old path can use it.
*   **Lockout risk and guard: origin mismatch.** If the app were served from a host other than the
    issuer, every exchange would be refused. The allowed origin is logged at startup and the server
    refuses to start on an unparseable issuer; the dev check below runs before any production
    deploy.
*   **Admin MFA** is unchanged, with its grace path and `ADMIN_MFA_REQUIRED=false` emergency switch.

### Incident runbook

`docs/compliance/incident-runbook.md` called `/admin/*` and `/metrics` with a bearer token. It is
rewritten to use a console session: sign in to the console (the account needs a second factor
anyway), then either use the console pages, or copy the `__Host-treato_session` value from the
browser's developer tools (Application, Cookies) into the runbook's `api` helper, which sends it as
a cookie with an `Origin` header equal to the issuer origin. The session lasts at most 24 h, 1 h
idle. Destructive calls need a step-up proof from `POST /account/step-up`, sent in
`X-Treato-Step-Up`. The runbook states that copying the cookie hands whoever holds it the session,
so it is done on the incident lead's own machine and the session is signed out afterwards.

## Alternatives Considered

### A: Store console roles in `user_global_roles`

*   **Pros**: Already exists. Several roles per user. Has a `granted_by` column.
*   **Cons**: Every row becomes a `global_roles` claim in every access token and
    an OpenFGA `platform:treato#<role>` tuple through the outbox trigger, so a
    console role would become backendgo platform power.
*   **Reason for Rejection**: It contradicts the 28 Oct founder decision that
    console admins are not platform admins.

### B: A new `console_members` table

*   **Pros**: Explicit grant record (who, when). Kept apart from the account
    row. Could hold several roles.
*   **Cons**: A second store next to `users.role`, which every admin check
    reads today. It needs a backfill from `users.role` and a join on every
    request. A rollback would leave the two stores disagreeing. The grant
    record already exists in the audit log (`update_user_role` is audited with
    actor and target).
*   **Reason for Rejection**: Nothing in the role matrix needs more than one
    role per person, and the audit log already records who granted what.

### C: Access token in memory, refresh token in an `HttpOnly` cookie

*   **Pros**: Smallest server change. Bearer stays the only request credential,
    so CSRF only matters on `/refresh`. Common in single-page apps.
*   **Cons**: The page still holds a bearer token, valid for 15 minutes, that
    script can send anywhere, including backendgo. Console routes would still
    have to accept bearer, so an admin's tokens in other apps would keep
    console power.
*   **Reason for Rejection**: It contradicts the repo convention that web apps
    keep no token in the browser (AGENTS.md, BFF pattern). It also leaves Q1's
    exposure open. A token-audience check would not fix this either: every
    directly issued token carries `aud = issuer` (`jwt.rs`) and `app_source` is
    set by the client, so no claim tells the console's token from the website's.

### D: Encrypted token cookie, as the website and Clinic OS BFFs do

*   **Pros**: Same pattern as `treato-website/lib/auth/session.ts` and
    `treato-clinic/src/lib/server/clinic-session.ts`. The server code downstream
    keeps verifying a real JWT.
*   **Cons**: Those apps are separate servers that do not own the session
    store. treato-auth does. Refresh-token rotation inside a cookie races with
    parallel requests and would set off reuse detection; the website needs
    per-session de-duplication for this. It needs a new encryption key to
    manage, and the cookie grows with the `tenants` claim (Clinic OS warns at
    3,800 characters). Revocation still depends on the `sessions` row.
*   **Reason for Rejection**: An opaque handle to a row the server already
    holds is simpler and revokes at once. Encryption solves a problem the IdP
    does not have.

### E: A separate BFF service in front of treato-auth

*   **Pros**: Matches the other web apps' shape.
*   **Cons**: A new deployable, a second origin or a path proxy, and
    server-to-server token handling, all for an app the Rust server already
    serves on the API origin.
*   **Reason for Rejection**: It adds a component without removing one.

### F: Install the existing double-submit CSRF middleware (`csrf.rs`)

*   **Pros**: Already written. A known pattern.
*   **Cons**: Its token cookie is readable by script by design, and it is not
    `__Host-`, so a sibling subdomain can overwrite it, which defeats double
    submit. It skips any request without a `cookie` header and decides "has
    session" by the substring `session=`. It needs a token fetch and a header
    on every call. On a single origin it adds nothing an `Origin` check does
    not already give.
*   **Reason for Rejection**: Weaker than an origin check on a single origin,
    and more code for the web app. It is deleted.

### G: A "cookie mode" on every sign-in endpoint

*   **Pros**: No token pair ever reaches the page's script.
*   **Cons**: Twelve handlers mint sessions (`login`, `otp`, `email_otp`,
    `phone`, `passkey_login`, `social`, `register_email`, `recovery_ladder`,
    `device`, `token`, `clients`, `refresh`), each with its own response path.
    It means twelve changes and twelve sets of tests on the most sensitive code
    in the service.
*   **Reason for Rejection**: The exchange gets most of the benefit with one
    endpoint. The sign-in-time exposure that remains is listed in the threat
    model. Wave 5's OIDC session is a natural point to revisit this.

### H: Keep accepting bearer tokens on console routes (even for a transition window)

*   **Pros**: Scripts and `curl` keep working. No second release.
*   **Cons**: Every access token of an administrator, held by up to ten other
    apps and their servers, stays a console credential.
*   **Reason for Rejection**: Decided against (Q1): bearer is refused on console routes from the
    first release, with no transition flag.

--------------------------------------------------------------------------------

## Non-Functional Requirements

*   **Security & Privacy**: Technical Plan §8. Cookie secrets are stored only as SHA-256 hashes.
    No personal data goes into the cookie, logs or audit text (existing `console_audit` rules).
    The origin check has no off switch.
*   **Performance & Latency**: A cookie request makes the same reads a bearer request makes today
    (account row, session row), the session found by a unique index on `browser_secret_hash`, plus
    at most one conditional idle write per minute per session. JWT signature verification is skipped
    on that path. Console traffic is a handful of people.
*   **Rollout & Rollback**: Technical Plan §9. The migration only adds columns. No runtime switch.

## Phase 2: Support and Read-only roles

Built on the founder's delegation (31 Oct 2026, "build everything end to end"), so the condition
"until a non-founder console member is named" no longer holds it back. **The design is
`docs/designs/console-team-roles-and-custom-roles.md` (Part A), and the table that says what each
role may do is `CONSOLE_ROUTE_ROLES` in `crates/api/src/handlers/console_guard.rs`** (see
`docs/ADMIN_CONSOLE_SECURITY.md` section 0 for what was built and what it refuses). The list
below is the first draft of this phase, kept for what it asked; where it differs, the Part A
design wins. Differences: the last-owner check is an advisory-lock-serialised count in its own
transaction (a `FOR UPDATE` over the owner rows does not order two writes through different
rows); the input wire value `owner` is accepted with `super_admin` and `superadmin`, and the
response role is `superadmin` for the Owner, as the profile writes it; Support also reads a
person's sessions, devices, sign-in history and memberships, each read audited.

*   `users.role` gains `support` and `read_only` (`ConsoleRole`: Read-only < Support < Admin <
    Owner). Old code reads both as `user`, which fails closed (`str_to_role` maps unknown strings
    to `user`).
*   `required_console_role` grows from the Phase 1 table. Fail closed: a route not in the table
    needs Admin, and Read-only gets an explicit allowlist of `GET` routes (not "every `GET`").
    Separate read and write rows with explicit methods, including `/metrics` and
    `POST /clients/register`, and org reads versus writes.
*   Support may unlock, resend verification, reset a password to the owner's channel and revoke
    sessions; it may not change contacts, remove factors, suspend, export or impersonate.
*   "Any write on an account that holds a console role is Owner-only" needs an exact route list, a
    rule for resolving a session-id target to its user, and the self-target and Owner-on-Owner
    rules.
*   The last active Owner cannot be demoted, suspended or deleted. "Active owner" is defined as
    `role = super_admin` and `status = active`; the check is one conditional `UPDATE` or a
    `FOR UPDATE` over the owner rows, with a concurrency test. (In Phase 1 an owner already cannot
    change their own role, so the last owner cannot demote themselves; another owner could
    demote them.)
*   The wire strings per endpoint (`owner`, `admin`, `support`, `read_only`, `user`; `super_admin`
    accepted as `owner` on input; the server writes `{:?}` lowercased, `superadmin`, today and the
    web normalises it) and the error for an invalid value.
*   A web role table that only hides controls, driven by the role in `/profile`; the server's
    `403 console_role_required` decides.
*   The impersonation question (Q2) stays: owners only.

--------------------------------------------------------------------------------

### Additional Resources

*   `docs/PARITY_PLAN.md`, Wave 2 item 3, decision P5
*   `docs/ADMIN_CONSOLE_SECURITY.md` (admin MFA, step-up, `ConsolePurpose`, `console_audit`, and
    the new cookie-session section)
*   `docs/designs/identity-authorization-program.md` §2 (terms), §7.3 (platform roles; one sentence
    superseded here), §9 D5 (session lifetimes)
*   Brain, `Governance/Open questions.md`: "Treato ID: who is a platform admin after the seat
    cut-over", decided 28 Oct 2026
*   Brain, `Operations/Sessions/2026-10-26-identity-authorization-plan.md` (C1; D5)
*   `treato-website/lib/auth/session.ts`, `treato-website/app/api/proxy/[...path]/route.ts`
    (same-origin mutation check), `treato-clinic/src/lib/server/clinic-session.ts`

### Future Improvements

*   Phase 2 (above).
*   **Audit console reads** of the lists of events (`/admin/audit*`, rights requests); the
    person-level reads are audited since Phase 2.
*   ~~Notice on a console role change~~ built with Phase 2: the person is e-mailed on every
    change (`Security.ConsoleRole.Changed`).
*   **Bind a browser session to its device**, refusing it when the user agent family changes.
*   **Set the cookie directly at sign-in**, once Wave 5's OIDC session design changes the hosted
    sign-in, removing the exchange.
*   `/metrics` for a scraper through `service_middleware` with a scope, if one appears.

--------------------------------------------------------------------------------

## Detailed Implementation Plan (Phase 1)

Paths are relative to the treato-auth root.

### Target Files to Create/Modify

1.  **`migrations/060_browser_sessions.sql`** (create). On `sessions`: `browser_secret_hash TEXT`
    with a unique partial index `WHERE browser_secret_hash IS NOT NULL`, and nullable
    `auth_amr TEXT[]`, `auth_acr TEXT`, `auth_time TIMESTAMPTZ`. Rollback note in the header, as in
    044. No change to `users.role` data.
2.  **`crates/common/src/user.rs`, `verification.rs`** (modify). `ConsoleRole { Admin, Owner }` and
    `User::console_role()`. Remove `is_admin()` and `is_super_admin()`.
3.  **`crates/storage/src/sessions.rs`** (modify). `BrowserSession { session, amr, acr, auth_time }`;
    `convert_to_browser(refresh_hash, secret_hash, assurance) -> ExchangeOutcome` (one transaction:
    `Converted`, `Invalid`, `Replayed` which revokes), `get_by_browser_secret(hash)`,
    `touch_browser_session`, `set_org(session_id, org_id, org_type)`. `SESSION_COLUMNS` and
    `SessionRow` are not touched.
4.  **`crates/api/src/cookies.rs`** (create). `cookie_value`, `with_cookie`, the `Set-Cookie`
    builders; `upstream.rs` and `sso.rs` use it.
5.  **`crates/api/src/web_session.rs`** (create). The issuer-origin parse, the origin table
    (`origin_allows`), `resolve_browser_session`, the claims mapping, `POST` and `DELETE
    /web/session`, `DELETE` records `Session.SignOut` (session id and request
    context, no secrets); sign-in itself is audited by the sign-in handlers.
6.  **`crates/api/src/middleware.rs`** (modify). `Credential`; `auth_middleware` cookie branch and
    shared tail; `admin_middleware` as in §2 with `MatchedPath`.
7.  **`crates/api/src/handlers/console_guard.rs`** (modify). `required_console_role`,
    `console_power`, `ConsolePurpose::RoleChange`.
8.  **`crates/api/src/routes.rs`** (modify). `/web/session` public routes under the strict limiter;
    step-up layer on `PUT /admin/users/:id/role`; delete the `/csrf/token` route.
9.  **`handlers/admin.rs`, `admin_users.rs`, `impersonate.rs`, `organizations.rs`, `sso.rs`,
    `login.rs`, `switch_org.rs`, `profile.rs`, `device.rs`** (modify). Call-site changes in §2,
    the LDAP mapping removed, the impersonation actor branch removed, `switch-org` and `/profile`
    for the cookie, `/device/authorize` accepting the cookie.
10. **`crates/api/src/csrf.rs`, `main.rs`, `config.rs`, `test_support.rs`, `config.toml`**
    (modify / delete). Delete `csrf.rs` and its setting; parse the issuer origin at start; test
    helpers for a cookie session and `Origin`.
11. **`web/src/lib/api.ts`, `auth.tsx`, `api-helpers.ts`, the pages that call `setTokens` or
    `getAccessToken`** (modify). Cookie only; the exchange, sign-out, one-time migration;
    `tenantsFromToken` becomes an async read of `/profile`; `console_role_change` in
    `StepUpPurpose` and a step-up on the role picker. Callers of `tenantsFromToken()`
    (`MyOrganizations.tsx`) are updated for the async read.
12. **Docs**: `docs/ADMIN_CONSOLE_SECURITY.md`, `docs/compliance/incident-runbook.md`,
    `AGENTS.md` "Conventions" (the web app uses the server's own cookie session).

### Verification Plan

No local Postgres or local backend runs on this Mac (founder rule). DB-backed tests use the
`treato_test_dev*` databases on the dev server, at `--test-threads=2`. Nothing runs against
production. Nothing is pushed or deployed by an agent.

*   **Build and lint**: `cargo build --workspace --all-targets`; `cargo fmt --all --check`;
    `cargo clippy --workspace --all-targets -- -D warnings`; `cd web && npm run typecheck` and a
    Vite build to a temp directory.
*   **Tests, each of which fails without its fix**: bearer refused on console routes; cookie
    accepted; foreign or missing `Origin` refused; exchange single-use and a replay revokes;
    logout and revocation end the cookie; step-up and admin MFA still enforced under the cookie;
    impersonation no longer honours `user_global_roles`; LDAP no longer grants admin; the role
    change needs step-up; the claims mapping; the origin parse and its start-up refusal;
    `storage/tests/sessions_queries.rs` cases for `convert_to_browser` including a concurrency
    test.
*   **E2E on dev, after the founder deploys**: Playwright WebKit headless against
    `devauth.treatoapp.com` with a founder test account: the cookie attributes, `localStorage`
    empty after sign-in and after the migration of a pre-seeded token pair, console pages load,
    sign-out gives `401` after. `curl` against dev: a cookie plus `Origin: https://example.invalid`
    gets `403`, an admin bearer on `/admin/users` gets `401 console_session_required`. Record the
    result in the brain with the date and the dev commit.

### Deploy-time checks (founder, before pushing `main`)

*   `JWT_ISSUER` (`jwt.issuer`) in Dokploy must be exactly the origin the browser uses
    (`https://auth.treatoapp.com` on prod, `https://devauth.treatoapp.com` on dev): a scheme, a
    host and optionally a port, and no path. The server refuses to start otherwise.
*   The console and account pages must be opened on that same origin. A different host cannot sign
    in (every exchange is refused).
*   Anyone running `curl` against `/admin/*` with a token (the incident runbook was the only
    documented caller) needs the cookie method in the rewritten runbook.

--------------------------------------------------------------------------------

<!-- Provenance: Indicates initial structural drafting via EGM; resolved after Goldfish review. -->

*Drafted with EGM*
