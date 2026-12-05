# Lullaby flows and contracts

*   **Author:** Chakravarthi Chintapatla (with Claude)
*   **Status:** Approved (by the founder, 27 Nov 2026, with the two proposed defaults in Open Questions)
*   **Date:** 2026-11-27 (revised after Goldfish review stages 5–9)
*   **Companion to:** [`design-system.md`](./design-system.md), approved 27 Nov 2026, which covers how Lullaby looks.
    This document covers how its flows behave and what integrators and operators can rely on.

--------------------------------------------------------------------------------

## Overview

Lullaby is a self-hosted sign-in service. Two groups build on it:
- **Integrators** write apps that send people to Lullaby and read what comes back: authorize parameters, redirects,
  tokens, error codes, webhooks and the `@lullaby/auth-client` package.
- **Operators** run a deployment and shape its hosted pages: sign-in methods, branding, text, custom CSS and
  configuration.

Both groups need the same two things from Lullaby:
- what they build keeps working across upgrades;
- the person signing in gets the same behaviour every time.

The founder asked for Lullaby to be "as stable as WorkOS". The vendors' published documentation (see Additional
Resources) shows where that stability actually lives:
- **Not in the markup.** Neither WorkOS nor Clerk promises stable markup. Clerk says component updates "might change
  the DOM structure in a way that breaks custom CSS".
- **In flows and contracts:**
  - named pages (WorkOS's `data-hak-page`);
  - a short, documented list of authorize parameters;
  - coded errors;
  - versioned APIs with a support window;
  - a changelog of behaviour changes;
  - tests that catch regressions before release.

The approved design system already publishes `data-lx-part` names with a deprecation period, which neither vendor does
for its markup. This document adds the behaviour half. Its main outcomes:
1. **One definition of each sign-in flow** (its steps, what each step asks the server, where each answer leads) and one
   two-stage way to finish a sign-in.
2. **One error contract,** so the hosted pages react to codes, never to English sentences.
3. **A documented list of authorize parameters,** each supported, ignored or refused, with no parameter dropped
   silently.
4. **A public contract with checks:** every name an integrator or operator relies on is listed, and the build fails
   when one disappears without a deprecation.
5. **A browser suite:** every flow and its failures, in three browser engines, against a real server.
6. **Sign-in counters** that show where sign-ins fail.
7. **A written compatibility promise for 1.0.**

## The Problem

### What a sign-in is

A person signing in moves through steps:
1. identify themselves (email or phone);
2. prove it with a code, a password or a passkey;
3. perhaps pass multi-factor authentication (**MFA**: a second check, such as a code from an authenticator app);
4. perhaps accept the app's required terms;
5. return to the app.

These steps aren't written down anywhere as a whole. They are spread through page components, each page finishes a
sign-in its own way, and nothing checks that they agree.

The evidence below comes from a code inventory taken on 27 Nov 2026 at commit `0c0d5f8`. Each finding names its file,
and three independent reviewers re-checked the findings.

### The flow lives in one large page, and its ending is written three times

- `web/src/pages/UniversalLogin.tsx` is 1,872 lines, with 14 steps in a string union and about 40 pieces of state.
  Transitions happen inside individual handlers.
- The end of a sign-in (required terms, then a web session or a return to `/authorize`) is written separately in
  UniversalLogin, MagicLink and SsoFinish.
- They have already drifted, on the magic-link page:
  - It refuses to continue when the account has an authenticator ("go back and sign in another way"), although the
    server already answers `/magic-link/verify` with `requires_mfa` and an `mfa_token`.
  - It skips the required-terms check that the other two pages run.
- Terms are enforced only in the browser. No server check on `/authorize` stops a client that skips the page's
  check.

### Refresh, Back and expiry are accidents, not decisions

- Steps never touch browser history, so Back leaves the sign-in altogether.
- A refresh starts again at "identify", because the current step and its short-lived tokens live only in memory.
- Each page handles expiry, lockout and rate limits its own way.

### The hosted pages depend on English sentences from the server

Lullaby answers errors in four shapes today:
- plain `{"error":"<English>"}`;
- flat coded `{"error":code,"message"}`;
- the nested shape of the versioned `/v1/security/*` API;
- OAuth's `{error, error_description}`.

The routes people sign in through use the plain shape:
- About 338 sites in 32 handler files build `Json(ErrorResponse { error: "<English>" })` directly. Five files each
  define their own `ErrorResponse` struct.
- So the web finds the meaning by searching that text. `friendlyError`, `isMfaExpired`, `isNoPasswordError`,
  `isPasswordResetRequired` and `parseLockoutSeconds` (`web/src/lib/api-helpers.ts`) look for "temporarily locked"
  and "Invalid or expired MFA", and read the number out of "Try again in N seconds".
- Rewording a server message changes what the sign-in page does, and no test notices. The person sees those messages
  in English whatever their language.

Borrro's phone app, the first integrator, does the same: it matches Lullaby's English with regular expressions. It
hasn't shipped its move to Lullaby yet.

### Contracts drift because nothing checks them

- `/authorize` silently drops `login_hint`: it isn't a field of `AuthorizeRequest`. `prompt=none` isn't supported
  (it is treated as no prompt). Neither fact is documented.
- `site/content/docs/reference/errors.mdx` lists codes that don't exist, and the 429 response is described in two contradictory
  ways.
- The console's offline list of webhook events is a hand copy that is missing `Security.Alert`. The live list comes
  from `GET /admin/webhooks/events`.
- The OpenAPI snapshot test fails on any change, so it can't tell a harmless addition from a breaking removal. About
  119 of about 413 routes are documented in OpenAPI at all; `/magic-link/*` isn't one of them.
- No document says which parameters, page names, error codes, events, configuration keys or text keys are public, or
  how long a deprecated one keeps working. Before 1.0, any minor version may change a wire format.

### Nobody has tested a sign-in the way a person does it

- No test renders UniversalLogin, MagicLink, Consent, Device or SsoFinish.
- The new screenshot run is WebKit only, against a mocked API, and not part of CI.
- `scripts/e2e.sh` boots a real server but drives it with the TypeScript client, not a browser.
- No real browser has signed in against a real Lullaby server in a test, in any engine.

### Nobody can see whether sign-in is getting worse

- The server exposes 24-hour totals, and nothing per sign-in route or per app.
- The version in the metrics is hard-coded to `1.0.0`.

### Why now

Borrro signs everyone in through Lullaby, and other integrators will follow at 1.0. Each gap costs little to fix while
there is one integrator, and a lot once integrators depend on today's accidents: the refresh behaviour, the English
messages, a parameter that happens to work.

## Goals

1.  **Every sign-in flow is defined once.**
    - A single definition per flow names its steps, the server call each step makes, the next step for each answer,
      and its endings.
    - Sign-in, sign-up, MFA, magic link, SSO return and invitation run from definitions.
    - Recovery, consent, device and organization setup follow in later phases (§9).
    - **Done when:**
      - no page component decides where one of these flows goes next;
      - every flow finishes through the same two-stage ending (§1.2);
      - the server refuses to mint an authorization code while required terms are pending, at every place it
        mints one (§1.2).
    - Routes that issue tokens directly to native apps (`/email/otp/verify`, `/social/token`, …) leave terms to the
      app, as the design of `consents.rs` intends.
2.  **Edge cases behave the same everywhere, by design.**
    - Each flow states its default behaviour for refresh, Back, Forward, a second tab, an expired step, a wrong code,
      the rate limit, a locked account and a network failure.
    - Each step lists only where it differs.
    - **Done when** every distinct behaviour has a browser test.
3.  **One error contract.**
    - Every route except OAuth's, SCIM's and the versioned `/v1/*` APIs answers errors as
      `{"error": code, "message", "retry_after"?}`.
    - Hosted and account pages map codes to translated text and never read server English.
    - **Done when:**
      - a test fails if a hosted or account code has no translation;
      - no handler builds an English-only error body.
4.  **Every public name is listed, and losing one fails the build.**
    - The surfaces are those in §4.1.
    - Adding a name passes once it's written to its list. Removing or renaming one fails unless
      `contracts/deprecations.toml` records it and the lifecycle in §4.3 allows it.
    - **Done when** the contract check runs on every pull request and fails on an unlisted removal.
5.  **Authorize parameters are complete and pinned.**
    - Every parameter in §2 is supported, ignored or refused, and none is dropped silently.
    - **Done when** every parameter in the table has its status documented and a browser test.
6.  **Real browsers sign in against a real server, in CI.**
    - Each flow and each distinct edge-case behaviour runs in Chromium, Firefox and WebKit, at desktop and phone
      widths, against a running Lullaby in test mode.
    - Passkeys run in Chromium only.
    - **Done when** a regression fails a pull request or the main-branch run.
7.  **Sign-in counters show where sign-ins fail.**
    - The server counts each sign-in route's outcome per app, including native apps that never load the hosted
      pages.
    - Operators read the counts from `/metrics`.
    - **Done when** an operator can see, per app, how many requests each sign-in route received and which error codes
      stopped them, and how many sign-ins each route completed.
8.  **A written compatibility promise for 1.0.**
    - The docs state what is public, what a major, minor or patch release may change on each surface, and how
      deprecations work.
    - **Done when:**
      - a test fails if a `contracts/` file has no section in `compatibility.md`;
      - the first release that ships this has a Behaviour section in its changelog.

## Non-Goals

*   **Anything visual.** Tokens, components, part names, layouts and screenshots belong to `design-system.md`. This
    document adds one public hook beside its part names (`data-lx-page`, §1.4) and registers the design system's
    names in `contracts/`.
*   **Uptime and SLAs** (service-level agreements). Lullaby is self-hosted; keeping a deployment up is the operator's
    job. Stability here means upgrade safety and consistent behaviour.
*   **Date-based API versions and parallel long-term-support (LTS) lines.** Operators choose when they upgrade, which
    removes the reason SaaS vendors such as Clerk need them (Alternative D).
*   **New sign-in methods or factors.** The flows are re-expressed, not extended. The exceptions are the authorize
    parameters in §2, server-side terms enforcement, and the magic-link MFA step, which close existing gaps.
*   **Moving the console's pages onto flow definitions.** The console is a tool. It gets the error contract (Goal 3)
    in English only.
*   **Native SDK screens and embeddable components.** Apps such as Borrro's draw their own screens. Their contract is
    the API, which Goals 3 to 5 cover, and the sign-in counters count their calls too.
*   **Moving the consent and signed-out pages into the React frame.** `design-system.md` Phase 4 does this. This work
    depends on it and puts consent on a definition only afterwards.

## Open Questions

Settled in the Technical Plan:
- where flow state lives (§1.3);
- the versioning model (§7.1);
- the order of work against `design-system.md` (§9);
- the browser matrix and its budget (§5.3);
- what the sign-in counters contain (§6.2).

Two choices are the founder's, with a proposed default:

*   **How long a deprecated name keeps working.** Proposed:
    - from 1.0, until the next major release;
    - never less than 90 days after `deprecated_on`, which CI checks. 90 days is one quarter, so an operator who
      upgrades quarterly sees a warning before anything is removed;
    - before 1.0, a `deprecations.toml` entry and removal in the next minor release, with no day floor (§4.3).
*   **Whether the sign-in counters are on by default.** Proposed: on, kept only in the operator's own deployment, with
    a setting (`[telemetry] sign_in_counters`, environment variable `TELEMETRY_SIGN_IN_COUNTERS`) to turn them off.

## Critical User Journeys (CUJs)

### CUJ 1: An integrator pre-fills the sign-up

*   **Given**: an app that knows the person's email and wants them to create an account.
*   **When**: it sends them to `/authorize?…&login_hint=asha@example.com&screen_hint=sign-up`.
*   **Then**:
    - The hosted page opens on sign-up (`data-lx-page="sign-up"`) with the address filled in.
    - `login_hint` is removed from the page's URL on load.
    - A browser test proves each parameter in §2 behaves as its status says.

### CUJ 2: A person refreshes in the middle of signing in

*   **Given**: someone on the email-code step, and someone else on the authenticator-code step.
*   **When**: each presses refresh, then Back.
*   **Then**:
    - Both return to identify, with the existing notice "That took too long. Sign in again."
      (`ul.too_long_sign_in_again`). Only identify survives a refresh: the code steps need the identifier, and the MFA
      token was only in memory. No identifier is stored in the browser, so the person types it again.
    - Back from identify leaves the sign-in, as it does today.

### CUJ 3: A server message is reworded

*   **Given**: a contributor changes the English `message` of the lockout error.
*   **When**: the change is built.
*   **Then**:
    - Nothing on the hosted page changes. The page reacts to `account_locked` and `retry_after`, and shows the
      catalogue's text in the person's language, with the wait in that language.
    - Adding a hosted or account error code without catalogue entries in every language the hosted pages ship (English
      and Hindi today) fails the build.

### CUJ 4: A contributor renames something public

*   **Given**: a pull request renames the page id `sign-in` or removes the error code `code_expired`.
*   **When**: CI runs.
*   **Then**:
    - The contract check (or `oasdiff`, for OpenAPI) fails, naming the list and the name.
    - It passes only once the old name still works in the code and `contracts/deprecations.toml` lists it with
      `deprecated_on` and `removed_in`. The changelog then lists it under Deprecated.

### CUJ 5: A magic link for an account with an authenticator

*   **Given**: someone with an authenticator app asks for a magic link from an app's sign-in, in the same browser
    they'll open it in.
*   **When**: they open the link.
*   **Then**:
    - The page asks for the authenticator code (the before-token stage), then any required terms (the after-token
      stage), and returns them to the app.
    - If they open the link in another browser or device instead, they're signed in there, and the page says "Go back
      to the device where you started to finish signing in to <app>". The app's request was parked in the first
      browser, and the PKCE verifier lives with the app there.
    - The browser suite asserts both outcomes.

### CUJ 6: A regression that only one browser shows

*   **Given**: a change that breaks pasting into the code field in Firefox only.
*   **When**: it merges to main.
*   **Then**:
    - The main-branch run fails on Firefox, with a trace and screenshot.
    - The release workflow refuses to build a tag whose commit hasn't passed the full matrix, or that has a CUJ spec
      marked `test.fixme` (§5.3).

### CUJ 7: An operator upgrades while still using something deprecated

*   **Given**: a deployment whose custom CSS uses a part name that is deprecated in the next release.
*   **When**: the operator upgrades.
*   **Then**:
    - The CSS keeps working.
    - The console flags the name when the CSS is saved, the page counts its use per app, and the release notes say
      which release removes it.
    - From 1.0, nothing is removed before the major release that `removed_in` names, and not before 90 days after
      `deprecated_on`. Before 1.0, removal waits for the next minor release.

--------------------------------------------------------------------------------

## Technical Plan (Architecture)

### The shape

```text
                       contracts/  (committed lists + deprecations.toml)
                              ▲  compared in CI with what the code exports; OpenAPI via oasdiff
                              │
 ┌──────────── web/src/flows/ ──────────────────┐        ┌─────────── crates/ ────────────────────┐
 │ flow definitions (data):                      │ calls  │ hosted and account routes              │
 │   steps · server call · answer → next step    │──────▶ │   errors: {error: code, message,       │
 │   endings · resumable · lost-state target     │        │            retry_after?}               │
 │ useFlow(): router navigation, resume, timers, │◀────── │ ErrorCode: one enum, one status each   │
 │   codes → catalogue text                      │        │ /authorize: §2 parameters;             │
 │ finishSignIn: before-token │ after-token      │        │   terms_required at every code mint    │
 └───────────────────────────────────────────────┘        │  route label → sign-in counters         │
        ▲ hosted pages render steps; data-lx-page         └────────────────────────────────────────┘
        │
 web/e2e/ browser suite: real server (smoke.sh bootstrap) + message capture
   Chromium · Firefox · WebKit, desktop + phone
```

Six parts follow (§1–§6), then the versioning model (§7), the risks of the browser-history design (§8) and the order
of work (§9).

### 1. Flow definitions

**1.1 What a definition is.** A flow is data, written in TypeScript under `web/src/flows/`. Each flow declares:
- **An id:** `identify`, `sign-in`, `sign-up`, `mfa`, `magic-link`, `sso-return`, `invitation` or `finish` in
  Phase 3; `recovery`, `consent`, `device` and `org-setup` later.
- **Its steps.** Each has:
  - an internal step id (`sign-in/password`);
  - the component that draws it;
  - the server call it makes, if any;
  - a map from each **outcome** to the next step or an ending;
  - whether it's resumable after a refresh;
  - its lost-state target;
  - whether its call needs a captcha token (`captcha`);
  - its timers.

  A step may have no screen. `sign-in/method`, for example, only routes from the answer of `/identify`.
- **Outcomes:**
  - for 2xx answers: `ok`, `requires_mfa`, `mfa_prompt` (the sign-in is complete, and the person is offered a
    second factor), `enrollment_required`, `password_change_required`;
  - for errors: the error code. An outcome the step doesn't map follows the flow's default for that outcome.
- **Endings:**
  - `signed_in`: hand over to `finishSignIn` (an `ok` answer from the last step leads here);
  - `continue(flow, step)`: hand over to another flow, such as identify continuing into sign-in or sign-up, or any
    flow entering `mfa`;
  - `cancelled`;
  - `failed(code)`;
  - `redirected`: SSO or social sign-in leaves for another site.

A small hook, `useFlow(definition)`, runs any definition. It retries a step's call once when the server answers
`captcha_required` and the step has `captcha` set, as today's `withCaptcha` does. Page components only draw the
current step and report what the person did; they never choose the next step. The full list of flows and steps is in
the Appendix.

**1.2 The ending, in two stages.** The server decides what a sign-in still needs, and its order is fixed by one rule:
**no access token exists until policy MFA is satisfied.** A Rust test enforces the rule across the first factors
(password, phone password, email code, SMS code, `/otp/verify`, magic link, social, upstream, LDAP and
`/register/email/complete`). A user-verified passkey counts as two factors (a product decision, in
`passkey_login.rs`), so the test exempts it. Every flow therefore finishes through two stages, driven by the
server's answers:

1. **Before the token.** The `mfa` flow:
   - the MFA challenge (authenticator code, backup code or passkey) when the server answers `requires_mfa`;
   - or forced MFA enrolment when it answers `enrollment_required`.

   It may end `redirected`, when an SSO organization's enrolment sends the person to their organization's sign-in.
2. **After the token,** `finishSignIn`:
   1. the passkey nudge (today's silent offer to add a passkey);
   2. required terms, when an app is waiting;
   3. consent;
   4. the return: to `/authorize` with the app's request, or to a web session for the account pages.

**The server enforces terms.** The check sits where authorization codes are minted. Five places build one today:
- in `authorize.rs`:
  - the `GET /authorize` path (`generate_auth_code`);
  - the first-party branch and the existing-consent branch of `POST /authorize` (`authorize_with_token`);
  - `authorize_consent`;
- in `social.rs`, the browser social sign-in (`complete_web_social_link`).

Phase 1 adds one helper, `require_terms_accepted` in `consents.rs`, and calls it before each of the five. While the
person has pending required terms, it refuses with `terms_required`, as `POST /authorize` already refuses with
`consent_required`. How the refusal arrives depends on the path:
- A `POST` answers `403 terms_required`.
- The two browser paths have no JSON channel (`GET /authorize` and the social callback). They redirect to the hosted
  sign-in page with the request, where the page's terms step runs.

Routes that issue tokens directly to native apps (`/email/otp/verify`, `/social/token`, …) leave terms to the app, as
the design of `consents.rs` intends.

`finishSignIn` calls `POST /authorize` and shows the terms step only when the call is refused with `terms_required`.
It makes no pre-check. The web handling ships in the same phase as the refusal, in `web/src/lib/oauth.ts`:
`completeOAuthFlow` throws `ApiError` (not a plain `Error`) and sends `terms_required` to the existing terms step.
Magic links get the check this way too. The consent step reuses `followOAuthResult` and `holdConsentToken`.

UniversalLogin, MagicLink and SsoFinish stop writing their own endings. Magic links gain the MFA challenge, a web-only
change because the server already answers `requires_mfa`, and they gain terms.

**1.3 Where state lives (decided).**

- **What survives a refresh today.** `/authorize` already puts the whole OAuth request into the `/universal-login`
  URL. What a refresh loses is the current step and short-lived tokens (`mfa_token`, `signup_token`, the consent
  token).
- **Navigation:**
  - Each step change goes through react-router's `navigate(url, { state })`, never a raw `history.pushState`, which
    would fall out of step with the router's own `history.state`.
  - The URL itself doesn't change, apart from removing `login_hint` on load (§2).
- **What `history.state` holds:** `{ v: 1, flow, step }` and nothing else. No identifier is written there, because
  browsers save `history.state` to session-restore files. After a refresh the person types the identifier again.
  Keeping it in `sessionStorage` instead would bring back exactly the exposure this avoids. Restarting at identify
  costs the person one retyped address, and only on a refresh in the middle of a code step.
- **Rules:**
  - Back and Forward move between steps.
  - Only identify survives a refresh, plus the waiting steps that need no secret (`magic-link-sent` and
    `invitation`). Every other step is `resumable: false`, because it needs the identifier, a `request_id` or a
    short-lived token that the page no longer has.
  - The lost-state target of every non-resumable step is identify, with the existing notice
    `ul.too_long_sign_in_again`. It is reached with `replace`, so Back doesn't return to the dead step.
  - Endings use `location.replace`, so Back from the app doesn't re-enter a finished sign-in.
  - An unknown `v` or step id (after an upgrade) restarts the flow.
  - The magic-link page removes the token from its URL once it's verified, so a refresh never re-verifies a used
    token.
- **Magic links.** The app's request stays parked in `localStorage`, scoped to the browser:
  - The request isn't secret (`state`, `code_challenge`, `nonce`), and binding the link to the browser that asked
    for it is the point.
  - A link opened elsewhere signs the person in there and tells them to return to where they started (CUJ 5).
  - The SSO return works similarly in spirit: it parks the request in that tab's `sessionStorage`, and the server
    holds only a short `flow_id` handoff.
- **Threat model.** Tokens held in memory and tokens held in `sessionStorage` are equally readable by a script that
  gets into the page. What differs is how long a token lives. The hosted pages keep short-lived tokens in memory and
  write none to storage, and a step that loses one says so (Alternative J describes the cookie option if refresh-loss
  turns out to be common).

**1.4 Public page ids, internal step ids.**
- **`data-lx-page`** (public) sits on the element that carries `data-lx-part="root"`, with one of ten coarse values:
  `sign-in`, `sign-up`, `mfa`, `recovery`, `consent`, `device`, `invitation`, `org-setup`, `magic-link` and
  `signed-out`. `signed-out` is reserved until design-system Phase 4 moves that page into the React frame.
  - Like WorkOS's `data-hak-page`, it lets custom CSS target a page.
  - **One constant defines the ids:** `pub const PAGES` in `crates/common/src/branding/css.rs`, beside `PARTS`. The
    selector validator, the registry exporter and the TypeScript type of `SignInFrame`'s page prop all use it.
  - **Which page component has which id:**

    | Page ids | Page components |
    |---|---|
    | `sign-in` | `UniversalLogin`, `SsoFinish`, `SsoConfirm`, `AppHandoff` |
    | `sign-up` | `EmailVerify` |
    | `recovery` | `PasswordReset`, `PhonePasswordReset`, `PasswordResetComplete`, `RecoverAccount`, `RecoverCancel` |
    | `device` | `DevicePage` |
    | `consent` | `ConsentPage` |
    | `org-setup` | `OrgSetup` |
    | `invitation` | `Invite` |
    | `magic-link` | `MagicLink` |

    `mfa` is set while the `mfa` flow runs, on whichever page hosts it (Phase 3). Until then the MFA steps carry
    their page's id.
  - **Selector rule:** `[data-lx-page="<id>"]` is accepted only as an ancestor qualifier before a `[data-lx-part]`
    selector (`[data-lx-page="sign-in"] [data-lx-part="title"]`), and refused as the last compound. Otherwise
    `[data-lx-page="x"] { display: none }` would hide the whole frame. `CONTRACT_VERSION` stays 2, because no existing
    selector changes meaning.
  - Page ids are listed in `contracts/css.txt` and follow the deprecation rules.
- **`data-lx-step`** (internal) sits on the element that carries `data-lx-part="card"`, and carries the fine-grained step id for the browser
  suite. It isn't public, isn't in `contracts/`, and may change in any release, so the internal structure can
  evolve.

**1.5 Edge cases: defaults and exceptions.** Each flow states one default per case; a step lists only its exceptions.

| Case | Flow default |
|---|---|
| Refresh, Back, Forward, expiry | Generated from `resumable`, the lost-state target and `timers`, not written separately. |
| Back after the server accepted that step (for example, from the MFA challenge back to password) | Go to the earlier step's lost-state target. |
| A second tab | Each tab is independent. |
| A wrong code | Stay on the step; show the code's text; keep the input focused. |
| The rate limit and a locked account | Show the code's text with a countdown from `retry_after`; disable submit until it ends. |
| A network failure | Keep the input; show `error.network`; allow a retry. |

`site/content/docs/reference/flows.mdx` is generated from the definitions: one plain-text diagram per flow, its exceptions, and
the routes each flow calls (taken from the steps' `call` fields). The browser suite has one test per distinct
behaviour, not one per step and case.

**1.6 Why no state-machine library.** XState would do this. But `design-system.md` rules out new runtime dependencies
on the hosted pages, and these flows are linear enough for a typed map and one reducer. The definitions are plain
data, so a library could run them later without rewriting the flows.

### 2. Authorize parameters

Each parameter has one of three statuses:
- **supported:** it does what the table says;
- **ignored:** accepted and documented as having no effect, as RFC 6749 allows;
- **refused:** a documented error, returned to the app's redirect URI.

The same rules apply to parameters pushed through PAR (pushed authorization requests, RFC 9126). PAR carries every
parameter in the table (`par.rs`: `PushedAuthRequest`, `par_data` and the copy block in `authorize.rs`), and a pushed
`request` is refused like a direct one.

| Parameter | Status | Behaviour |
|---|---|---|
| `login_hint` | supported | Up to 320 characters (longer: ignored). Pre-fills identify. The hosted page removes it from its URL on load, and from the copies of the request it has parked in browser storage. `/universal-login` and `/magic/*` send `Referrer-Policy: no-referrer`. |
| `screen_hint` | supported | `sign-up` or `sign-in`. `sign-up` on a client with sign-up off shows sign-in. Any other value is ignored. |
| `prompt=none` | refused | `interaction_required`, which OpenID Connect Core 3.1.2.6 permits when the server won't sign people in silently. Supporting it is a future improvement (Future Improvements). |
| `prompt=login`, `prompt=consent` | supported | As today. |
| `prompt=select_account` | refused | `account_selection_required` (Lullaby has no account chooser). |
| `organization`, `ui_locales` | supported | As today. |
| `domain_hint`, `max_age`, `id_token_hint`, `acr_values`, `claims` | ignored | Listed in the docs. Supporting one later is a minor release. |
| `request` (signed request objects) | refused | `request_not_supported`. |

Parameters not in the table are ignored, as RFC 6749 says, and the docs say so. `/authorize` gains the `login_hint`
and `screen_hint` fields. The web already parses `login_hint`, pre-fills identify with it and parks it, so Phase 1
adds only the server forwarding and the `no-referrer` header (`security_headers.rs`). Each row gets a browser test.

### 3. The error contract

**3.1 One shape.**

```json
{ "error": "account_locked", "message": "This account is locked for 120 seconds.", "retry_after": 120 }
```

- `error` is a code from `ErrorCode`, and its meaning never changes.
- `message` is English, for logs and developers; nothing may branch on it.
- `retry_after` (seconds) appears on 429 responses and lockouts, alongside the `Retry-After` header.

**What it covers:**
- Every route: the hosted sign-in routes, the account routes, the management API and the console.
- Bodiless refusals from middleware (`json_for_bare_errors`). Each bare status becomes its code, with `Retry-After`
  copied into `retry_after`. A bare 401 becomes `{"error":"unauthorized","message":"Unauthorized"}`.

**Exceptions:**
- OAuth endpoints keep RFC 6749's `{error, error_description}`.
- SCIM keeps RFC 7644's shape.
- The path-versioned `/v1/security/*` API keeps its nested shape, because changing it under `/v1` would break the
  promise its version makes.

**3.2 The error-code list (`ErrorCode`).** A Rust enum in `crates/api` holds every code (`crates/common` has no
`http` dependency). Its variants are seeded from the codes `ApiError` already carries. For each code:
- its HTTP status (one only);
- a one-line meaning;
- whether it carries `retry_after`;
- its audience: `hosted`, `account` or `admin`. A code's audience comes from the route that sends it.

The codes the hosted pages, the flows and Borrro branch on:

| Code | Status | `retry_after` | Audience |
|---|---|---|---|
| `invalid_code` | 400 | | hosted |
| `code_expired` | 400 | | hosted |
| `mfa_expired` | 401 | | hosted |
| `invalid_or_expired_link` (the spelling in use today) | 401 | | hosted |
| `account_locked` | 403 | yes | hosted |
| `rate_limited` | 429 | yes | hosted |
| `terms_required` | 403 | | hosted |
| `no_account`, `password_expired`, `no_password` | | | hosted |
| `social_token_invalid`, `social_provider_not_configured` | | | hosted |
| `captcha_required`, `captcha_failed` | | | hosted |
| `method_disabled`, `sso_required`, `password_login_disabled`, `otp_unavailable` | | | hosted |
| `invalid_grant` (OAuth) | | | hosted |
| `unauthorized` | 401 | | reserved for bodiless refusals from middleware, with a test |
| `interaction_required`, `account_selection_required`, `request_not_supported` | | | OAuth redirects to the app |

A blank status is the one status that code's routes send today (the first rule below settles any code that has two).

**Rules:**
- The status comes only from `ErrorCode::status()`. During Phase 1 the constructors that name a status stay as hidden
  shims that produce today's body, so each batch can land alone; Phase 1 ends by deleting them.
- A code used with two statuses today is split, and the 400 use keeps the name. A lockout is `account_locked` (403)
  on password sign-in; the phone route answers `rate_limited` (429) with `retry_after`.
- Coarse labels (`validation_failed`, `forbidden`) are split before 1.0 wherever a hosted page needs a precise
  message. `unauthorized` is reserved for bodiless refusals from middleware: handlers that send a 401 with their own
  reason use that reason's code.
- Codes Borrro already uses keep their spelling: `method_disabled`, `captcha_required`, `sso_required`,
  `otp_unavailable`, `password_login_disabled`.
- From 1.0, a code is never renamed, and a minor release adds a code only for a new situation (§4.3). The splits above
  happen before 1.0.

**Generated from the enum:**
- `site/content/docs/reference/errors.mdx`;
- `contracts/errors.json`;
- the OpenAPI error enum;
- a check that every `hosted` and `account` code has text in the web catalogue (`error.<code>` in every language the
  hosted pages ship: English and Hindi today). Admin codes stay English, as the console does.

**3.3 The web side.**
- Every helper that reads English goes: `friendlyError`, `isMfaExpired`, `isNoPasswordError`,
  `isPasswordResetRequired`, `parseLockoutSeconds`, and the 12 page files that call them.
- The console and account code that compares `err.message` with a code changes to `errorCode(err)` in the same pull
  request as the server change that sends the code: `consoleErrorText`, the `invalid_session` and `origin_refused`
  entries of `SERVER_TEXT`, `adminErrorText`, `AdminApiError` (which keeps the response body) and `SecurityTab.tsx`.
- `errors.ts`'s existing `describeError` reads the catalogue for every locale, English included
  (`CATALOGUES[locale]['error.' + code]`; `translate()` returns nothing for English, so it can't be used here). The
  fallback order is the catalogue, `consoleErrorText`, `SERVER_TEXT[message]`, `message`, then the fallback text.
  `SERVER_TEXT` stays for the console.
- Wait times are written with `Intl.RelativeTimeFormat` in the page's language, replacing the English `waitText`.
- Each server batch ships with the web code that reads it (§9, row A), so no release has a server that sends codes
  and a page that still reads sentences.

**3.4 First-party clients.** The shape change is a wire change. It is safe now because Lullaby has no third-party
integrators before 1.0, and the first-party clients change with it:
- `@lullaby/auth-client` reads both shapes until 0.6.0 (it is 0.4.0 today). Its `isTokenRefusal` accepts the old 401
  body and the new one, and a test replays both. The new match requires the keys to be exactly `{error, message}`
  with `error === "unauthorized"`.
- Borrro's app reads codes before its move to Lullaby ships. Its regular expressions (`borrro-mobile/…/helpers.ts`)
  are replaced, mapped from the table in §3.2, and a test in Borrro replays Lullaby's error answers.
- The auth-client fallback is removed in auth-client 0.6.0.

### 4. The contract registry

**4.1 What is public.** `contracts/` at the repository root holds one list per surface. Only surfaces that already
have a typed source in the code are listed in Phase 1:

| File | Surface | Exported by |
|---|---|---|
| `authorize-params.txt` | §2's parameters and their statuses | Rust (a constant list beside `AuthorizeRequest`) |
| `hook-events.txt` | webhook event names | Rust (`HookEvent::ALL`) |
| `css.txt` | `data-lx-part`, `-state` and `-variant` names, and `data-lx-page` ids | Rust (`css.rs`: `PARTS`, `STATES`, `VARIANTS` and the new `PAGES`) |
| `tokens.txt` | public `--lx-*` CSS tokens; an alias is marked `alias` | web (the table in `web/scripts/gen-tokens.mjs`) |
| `auth-client.txt` | `@lullaby/auth-client` exports per entry point | auth-client (by extending `scripts/check-dist.mjs`) |
| `metrics.txt` | Prometheus metric names and labels | Rust (a test renders `/metrics`) |
| `hosted-pages.txt` | hosted page paths and their query parameters | web (`hosted-pages.ts`, built from `brand_page.rs::page_label` and `document-title.ts::pageLabelOf`, with no third list of paths) |

Before 1.0 (Phase 5), each of these joins once it has a typed source:

| File | Surface | Source it needs |
|---|---|---|
| `webhooks/` | each event's payload, as a versioned JSON schema | a payload struct per event (today one `WebhookPayload` of `json!` values) |
| `config.txt` | `config.toml` keys and environment variables | a key list generated from `config.rs` |
| `headers.txt` | `X-Lullaby-*` request and response headers | one constant per header (today scattered literals) |
| `oidc.txt` | token claims (the `lullaby` claim block), `urn:lullaby:*` scopes, discovery fields | one constant list per kind |
| `branding.txt` | branding settings fields and text keys | a field list generated from the branding structs |

- **Format:** one entry per line, `name<TAB>attributes`, sorted; `#` starts a comment.
- **Not listed here:** HTTP operations and error codes. HTTP operations live in the three OpenAPI documents (public,
  management, internal) and are guarded by `oasdiff` (§4.4). Error codes live in `contracts/errors.json`, written
  from `ErrorCode` (§3.2), and the OpenAPI error enum guards their removal.

**4.2 The check.** One CI job generates each list from the code and compares it with the committed file:
- **A name added** in the code but not the file fails with "add it (`UPDATE_CONTRACTS=1`)". That setting writes the
  file, so every addition is a reviewed diff.
- **A name in the file but gone from the code** fails unless the lifecycle in §4.3 allows it.

Flow behaviour (which step follows which) isn't a public contract. It's reviewed in the definition diffs and guarded
by the browser suite.

**4.3 The lifecycle.** These rules apply from 1.0. Before 1.0, a removal or a split needs a `deprecations.toml`
entry and lands in the next minor release, with no day floor.

| State | In the code | In its list | In `deprecations.toml` |
|---|---|---|---|
| Active | yes | yes | no |
| Deprecated | yes, still works | yes | yes: `surface`, `name`, `replacement`, `deprecated_in`, `deprecated_on` (a date), `removed_in`, `reason` |
| Removed | no | no | yes, kept as history |

- **`removed_in`:** from 1.0, a major release. Before 1.0, the next minor.
- **When removal is allowed:** from 1.0, only when the workspace version has reached `removed_in` and at least 90 days
  have passed since `deprecated_on`. CI checks both. 90 days is one quarter, so an operator who upgrades quarterly
  sees a warning first. Before 1.0, only the first condition applies.
- **Error codes:** from 1.0, a code is never renamed. A minor release may add a code only for a situation that
  didn't exist before or used to return 5xx. A deprecated code keeps being sent for its situation until it's
  removed.

**How each surface warns while deprecated:**

| Surface | Warning |
|---|---|
| HTTP operations | `Deprecation: @<deprecated_on as a Unix time>` and `Link: <compatibility doc>; rel="deprecation"` (RFC 9745). No `Sunset`: a self-hosted deployment has no fixed shutdown date. |
| Authorize parameters | A log warning and a counter. The response is a browser redirect, so headers wouldn't reach the integrator. |
| CSS part names, page ids, tokens | Flagged when custom CSS is saved, and counted per app when the page is served. This uses the same path as the design system's `contract_version` warnings. |
| Config keys and environment variables | A warning at boot. |
| Webhook events and payload fields | The release notes, and the schema's `deprecated` keyword. |
| auth-client exports, text keys, claims, headers | The changelog, plus TypeScript `@deprecated` where it applies. |

**Built now:** the written rules, `deprecations.toml`, the CI check and the warning table.

**Built before 1.0** (the register is empty, so nothing fires yet; tests use fixture entries): the server code that emits
the warnings for the surfaces that exist (`crates/api/src/deprecation.rs`: the HTTP headers, the authorize log line, the
CSS note and per-app count, and the counter `lullaby_deprecated_use_total`; `crates/common/src/deprecation.rs`: the
register and the boot warning for config keys and variables). The console keeps no list of deprecated names.

**4.4 OpenAPI compatibility.**
- **`oasdiff`** compares each committed OpenAPI document with the generated one. It fails when an operation, a
  response field or an enum value is removed, a request field becomes required, or a type changes. It reads an
  ignore file generated from `deprecations.toml`, so a planned removal passes.
- **Route coverage:** the existing test `every_app_called_route_is_documented` (in `openapi.rs`) is extended. It
  already builds the route list from `ClassedRoutes` and fails for an app-called route that `ApiDoc` doesn't
  document. The decision it encodes:
  - hosted and app-called routes go in the public document, except the exact invitation-accept path (the public
    document refuses `/organizations`);
  - `/internal/*` routes go in the internal document, which holds only those service routes;
  - console `/admin/*` routes stay undocumented, as the declared `Admin` class of `RouteClass`.

  `/magic-link/*` joins `ApiDoc` and `APP_CALLED_PREFIXES`.
- **Error schemas:** `ApiErrorCoded` is renamed `ErrorBody` (with the `ErrorCode` enum) and `ApiErrorPlain` is
  deleted. `CodedError` and `OAuthError` stay, and `openapi_has_the_four_error_schemas` is updated.

**4.5 The event list.** The console reads `GET /admin/webhooks/events`, which already serves `HookEvent::ALL`. Its
offline fallback `HOOK_EVENTS`, which has drifted, is deleted. `hook-events.txt` is written from `HookEvent::ALL`.

### 5. The browser suite

**5.1 The harness.** A Playwright project in `web/e2e/`, using the `@playwright/test` already in `web/package.json`,
signs in against a real server, never a mock:
- **The server** is a Lullaby built from the commit, with Postgres and Redis, started by the bootstrap in
  `scripts/smoke.sh` (it already creates the database, a private Redis, the `localhost` origin for WebAuthn, the
  client configuration, the owner and the step-up proof). The bootstrap is extracted into `scripts/lib/server.sh`
  with `start <port> <db_url> <config_dir>` (creates the database) and `stop <port>`, so `smoke.sh` and the suite
  share it. The web build goes to `<config_dir>/static` (`npx vite build --outDir`), so the tracked `static/` is
  untouched. The main server listens on port 3105 and the identity provider on 3106.
- **Short timings** come from config, not new test-mode code. The e2e config sets short `otp_ttl_secs`,
  `lockout_duration_secs` and `mfa_challenge_ttl_secs`. The last is a new config key, beside `otp_ttl_secs`, that
  replaces the constant `MFA_CHALLENGE_TTL` in `crates/api/src/handlers/login.rs`.
- **Rate limits:** each test sends its own `X-Real-IP`, which `client_ip.rs` already honours from loopback, so each
  test has its own rate-limit bucket and parallel tests don't share limits.
- **Test mode** (`[test_mode]`, `site/content/docs/operations/test-mode.mdx`: fixed email codes for test addresses on a
  non-production deployment) gains one setting, `allow_loopback_http_issuer`, refused in production as test mode
  already is. With it, an organization's OpenID Connect (OIDC) provider may be a second Lullaby on loopback `http`.
- **Fixtures** are seeded the way `scripts/smoke.sh` does: `lullaby grant-owner`, then `/web/session`, then step-up
  proofs, with `ADMIN_MFA_REQUIRED=false` in the e2e config. Pending required terms and the SSO organization are
  created through console routes, which that session can call. A management key can't create them.
- **A capture server** receives email and SMS through Lullaby's signed-webhook providers: `EMAIL_WEBHOOK_URL` and
  `EMAIL_WEBHOOK_SECRET`, `SMS_WEBHOOK_URL` and `SMS_WEBHOOK_SECRET` point at it. Tests read recovery codes, step-up
  codes, magic links and SMS codes from it.
- **Factors:**
  - Authenticator codes are computed from the enrolled secret.
  - Passkeys use Chromium's virtual authenticator, so passkey tests run in Chromium only.
- **SSO:** a second Lullaby process (port 3106, database `lullaby_test_e2e_idp`) acts as the upstream OIDC provider.
  SAML stays in the Rust tests.
- **Identities and locale:** each test uses its own identity (`<test-id>+e2e@example.test`). The locale is pinned to
  English, so accessible names are stable.

**5.2 What runs.**
- The happy path of every flow, one test per distinct edge-case behaviour (§1.5), the CUJs, and each authorize
  parameter (§2).
- Assertions address `data-lx-page`, `data-lx-step` and `data-lx-part`, never CSS classes.
- Pure definition rules (this answer leads to that step) run in vitest without a browser.
- An axe accessibility pass runs on every step. It reuses `axeViolations` from `web/scripts/shots.mjs` and
  `web/tests/visual/axe-known.json`, and fails on serious or critical issues under WCAG 2.2 A and AA.

**5.3 The matrix and its budget (decided).**
- **Devices:** the desktop projects use Playwright's `Desktop Chrome`, `Desktop Firefox` and `Desktop Safari`. The
  phone projects use `Pixel 7` (Chromium) and `iPhone 14` (WebKit), and a 390×844 viewport for Firefox, which has no
  `isMobile`.
- **Pull requests:** Chromium at desktop width and WebKit at phone width. That covers Chrome-family desktop browsers
  and iPhone Safari's engine. Target: under 10 minutes with 4 shards, so a pull request gets its answer before the
  author has moved on.
- **Main:** Chromium, Firefox and WebKit at both widths. Target: under 30 minutes, the longest wait a merge can
  cost without people starting to work around it.
- **Release:** the release workflow builds a tag only if that commit passed the full matrix, and only if no CUJ spec
  is marked `test.fixme`.
- **Flaky tests:** retries run on `main` only, and Playwright's flaky report is posted to the run. A person marks a
  flaky test `test.fixme` with a link to an issue. There is no automatic quarantine: a bot that hides failures would
  let a whole flow ship untested while the gate reads green.
- **Locally,** on a Mac without Chrome: WebKit by default. Contributors run the full matrix in CI, or in the public
  Playwright Linux container.
- **Limits, stated plainly:**
  - Linux WebKit is not iOS Safari.
  - Passkeys run in Chromium only, so they go untested in the browsers where they're used most.

### 6. Sign-in counters

**6.1 What is counted.** The server counts by route, not by step. A route doesn't map to one step: `/email/otp/verify`
serves sign-in and passwordless sign-up, `/2fa/*` serves enrolment, the passkey nudge and the account pages, and some
steps call no route at all. The web's step ids stay internal and free to change.
- `lullaby_auth_requests_total{route,outcome,client}` counts requests on the sign-in and account routes. `outcome` is
  `ok`, a 2xx outcome (§1.1) or an `ErrorCode`.
- `lullaby_sign_ins_total{route,client}` counts completed sign-ins on the routes that issue tokens or a web session.
  Native routes are included, so Borrro's sign-ins count even though they never load the hosted pages.
- **`route`** comes from `route_policy.rs`'s `ClassedRoutes` record, the declared table that already lists every
  route. There is no third list.
- **`client`** is the `client_id` of a client the operator registered, `dynamic` for a client created by dynamic
  client registration (RFC 7591), and `none` when the request has no client. Dynamic clients aren't limited by the
  operator, so labelling each of them would grow without bound. Registered clients are the operator's own and few.
  The series are bounded by the declared routes, the `ErrorCode` list and the operator's registered clients.
- Clients send no flow headers; a client-asserted header could be forged and would add nothing.
- Operators read both counters from `/metrics`. A funnel page in the console waits for its own store (Future
  Improvements). `site/content/docs/reference/flows.mdx` says which routes each flow calls (§1.5), so an operator can read the
  counts as a funnel.

**6.2 What it may contain (decided).**
- Allowed: route, outcome, client.
- Never: identifiers, IP addresses, user-agent strings, or free text. The rate limiter's existing use of IP
  addresses is unchanged.
- Counts stay in the operator's deployment and go nowhere else.
- `[telemetry] sign_in_counters` (default on; the founder's call; environment variable `TELEMETRY_SIGN_IN_COUNTERS`)
  turns counting off.
- The docs list exactly what's collected, so an operator can explain it under India's Digital Personal Data
  Protection Act 2023 and the GDPR.

**6.3 The version metric.** `lullaby_info{version}` reads the real build version instead of the hard-coded `1.0.0`
(`handlers/metrics.rs`).

### 7. Versioning and the compatibility promise

**7.1 Model (decided: semantic versioning).** Semantic versioning (major.minor.patch) applies to the server, the hosted
pages and `@lullaby/auth-client`. The table below applies from 1.0; §7.3 covers the time before.
- A self-hosted operator chooses when to upgrade, so a release's version is the whole contract.
- Clerk-style dated API versions solve a SaaS problem (one upgrade for everyone) that Lullaby doesn't have
  (Alternative D).

| Surface | Patch | Minor | Major |
|---|---|---|---|
| Public names in `contracts/` | fixes only | add; deprecate | remove deprecated |
| HTTP operations in the public and management OpenAPI documents | fixes only | add; deprecate | remove deprecated |
| Error codes | fixes only | add (new situations only) | remove deprecated |
| How a flow behaves | fixes that match its definition | new behaviour behind a switch (from 1.0) | change defaults |
| Visual output (`design-system.md`) | may change | may change | may change |
| Console `/admin/*` routes (in no OpenAPI document) | may change, with notes | may change, with notes | may change, with notes |

- Visual output may change in any release, as at WorkOS and Clerk: custom CSS is protected by part and page names,
  not markup.
- The management API is every route reachable with a management key, documented in `openapi.management.json`
  (`site/content/docs/operations/management-api.mdx`). It's public.
- The internal OpenAPI document holds only the `/internal/*` service routes. Console `/admin/*` routes are documented
  nowhere; they are a declared route class (§4.4), and may change with notes.

**7.2 Behaviour switches.**
- **From 1.0,** a change to how a flow behaves (a new step, a new requirement) ships behind a named switch, off by
  default in minors and turned on by the next major, which lists it in the upgrade guide.
- **No switch is needed for:**
  - a security fix;
  - a fix that makes a flow match its definition.

  Both ship with an advisory in the changelog's Behaviour section.
- **Before 1.0,** behaviour changes ship without switches and are listed under Behaviour. Server-side terms
  enforcement and the magic-link MFA step ship this way.
- **The `[behaviour]` config table** is built with the first change that needs it.

**7.3 Before 1.0.**
- Releases may still break, under the same mechanics. Every break has a `deprecations.toml` entry with `removed_in`
  set to the next minor, and the changelog's Breaking and Behaviour sections list it. The 90-day floor and the rule
  that error codes are never renamed start at 1.0 (§4.3).
- At 1.0, §7.1's table applies in full.
- `site/content/docs/reference/compatibility.mdx` holds the promise, and `upgrading.md` gains one section per major.

### 8. Risks of the browser-history design

| Risk | Mitigation |
|---|---|
| Restoring a step whose state is gone | `resumable: false` plus a lost-state target reached with `replace` (§1.3). |
| An old bundle against an upgraded server | The server serves its own hosted pages, and asset names are hashed, so a reload gets the matching bundle. Only a tab left open across the upgrade runs an old bundle: an unknown code falls through `describeError` to its generic text, and `v` in `history.state` restarts unknown states. |
| Identifiers in session-restore files | None are written to `history.state`, and none to browser storage (§1.3). |
| A refresh in a code step loses the identifier | The person returns to identify with the notice and types it again. Alternative J is the next step if the counters show many restarts. |

### 9. Order of work, alongside `design-system.md` (decided)

Both plans edit `web/src/pages/` and the sign-in frame, so the order is fixed:

All four design-system phases have landed (commits `41c3655`, `21e887a`, `fab94ba` and `13f1262`). The sign-in
frame, its part names and the brand contract are in place, consent and the signed-out page are in the React frame,
and `css.rs` is at `CONTRACT_VERSION` 2.

| Order | This plan | Runs beside or after | Why |
|---|---|---|---|
| A | **Phase 1:** the error contract, the `/authorize` parameters, `terms_required` at every code mint (with its web handling in `oauth.ts`), and the registry and its CI. Three batches (1a hosted sign-in routes, 1b account routes, 1c the rest), each converting its server sites and the web code that reads them in the same pull request. A closing step then deletes the shims. | can start now | A server that sends codes must not meet pages that still read sentences, and design-system Phase 2 has landed, so there is no reason to split server and web. |
| B | **Phase 2:** the browser suite, against the pages as they are | now; before this plan's Phase 3 | Tests first: they record today's behaviour before the flow rewrite. |
| C | **Phase 3:** flow definitions for sign-in, sign-up, MFA, magic link, SSO return and invitation | after B | The step components move out of `UniversalLogin.tsx` keeping the part names design-system Phase 3 gave them; `contracts/css.txt` and the browser suite catch a lost name. |
| D | **Phase 4:** the sign-in counters | any time after A | Server-side and independent. |
| E | **Phase 5:** consent, recovery, device and organization setup on definitions; the before-1.0 registry lists (§4.1); the compatibility docs | after C | Consent and the signed-out page are already in the React frame (design-system Phase 4). |

- Each phase ends green: the existing gates, the contract check and, from B onward, the browser suite.
- Each phase reaches the operator's development deployment before a release. For Borrro, that is
  `id-dev.borrro.com` before `id.borrro.com`.

--------------------------------------------------------------------------------

## Alternatives Considered

### Alternative A: Fix the known bugs one by one, and leave the structure alone

*   **What it is:**
    - forward `login_hint`;
    - add the MFA step and terms check to `MagicLink.tsx`;
    - delete the drifted event fallback;
    - correct `errors.md`;
    - add codes to the few errors the web parses.
*   **Pros**:
    - A few days of work, smaller than first thought: the server already handles magic-link MFA and already serves
      the event list.
    - No conflict with the design-system build.
*   **Cons**: It leaves every cause in place:
    - about 338 error sites still answer in English;
    - nothing defines a flow;
    - nothing checks the public names;
    - no browser ever signs in under test.

    The magic-link gap came from copying the ending three times, the event list from copying by hand, and the docs
    from writing by hand with nothing checking them. The next copy drifts the same way.
*   **Reason for Rejection**: It shortens today's list without making the next one less likely. The individual fixes
    are still made, inside Phases 1 and 3.

### Alternative B: A server-side sign-in transaction

*   **What it is:** `/authorize` creates a transaction record (in Redis, with an expiry) holding the OAuth request,
    the current step and its tokens. The browser carries only its id, and every hosted endpoint takes it.
*   **Pros**:
    - Survives refresh, new tabs, crashes and device changes.
    - Keeps every token out of the browser.
    - The server knows each sign-in's exact step.
    - Auth0 works this way.
*   **Cons**:
    - It changes the request shape of every hosted endpoint, right before Lullaby promises stability.
    - New storage with its own expiry, clean-up and attack surface (transaction fixation, guessing).
    - Most of what it protects is already safe: the OAuth request survives a refresh in the URL.
*   **Reason for Rejection**: Its cost lands on the contract this work stabilises. It stays possible in a later major.

### Alternative C: A state-machine library (XState)

*   **Pros**: A mature model with tooling and guards.
*   **Cons**:
    - A new runtime dependency on the hosted pages, which `design-system.md` rules out.
    - The flows are linear enough for a typed map and one reducer.
*   **Reason for Rejection**: The dependency rule, and no need. The definitions are plain data, so adopting a library
    later doesn't mean rewriting them.

### Alternative D: Date-based API versions and an LTS line, as Clerk does

*   **Pros**:
    - Integrators choose behaviour per request.
    - Breaking changes can ship at any time.
*   **Cons**:
    - Every old behaviour would run side by side in one binary, and would need testing.
    - Clerk needs this because it upgrades every customer at once; a self-hosted operator picks a release.
    - An LTS line needs a team to backport security fixes, and Lullaby has two people.
*   **Reason for Rejection**: It solves a SaaS problem Lullaby doesn't have, at a cost it can't carry. Semantic
    versioning plus behaviour switches gives operators the same control.

### Alternative E: Let operators pin the hosted pages' version, as Clerk lets apps pin `@clerk/ui`

*   **Pros**: An operator with heavy custom CSS could keep an old look while upgrading the server.
*   **Cons**:
    - Several UI versions to ship and test against one server.
    - Release pinning and the part and page names already give most of the benefit.
*   **Reason for Rejection**: It duplicates what already exists, at the cost of testing several UIs.

### Alternative F: Keep mocked-API browser tests and extend `shots.mjs`

*   **Pros**:
    - Already built.
    - Fast, no database.
    - Good for visual states.
*   **Cons**:
    - A mock answers what its author expected, and every gap found sat between the page and the server.
    - WebKit only, so Chromium and Firefox are never exercised.
*   **Reason for Rejection**: It tests the pages alone, and the bugs are in what passes between them and the server.
    The mocked run keeps its job, the visual baselines.

### Alternative G: Keep English in `error` and add a `code` field

*   **Pros**: Nothing that reads `error` breaks.
*   **Cons**:
    - A fifth shape beside the four in use, so integrators keep guessing which shape a route uses.
    - Two overlapping fields forever.
    - OAuth's convention, and Lullaby's own flat coded shape, already put the code in `error`.
*   **Reason for Rejection**: Before 1.0, with only first-party clients that change in step (§3.4), is the cheapest
    moment to settle one shape.

### Alternative H: Send sign-in data to a product-analytics service

*   **Pros**: Funnels and dashboards without building any.
*   **Cons**:
    - Every person signing in would be reported to a third party, which needs consent banners and data-processing
      agreements. Self-hosting is meant to avoid exactly that.
    - It also adds a script to the hosted pages.
*   **Reason for Rejection**: Sign-in counts stay in the operator's deployment. `/metrics` answers Goal 7.

### Alternative I: A hand-written OpenAPI compatibility check in Rust

*   **Pros**: No extra tool; it runs in `cargo test`.
*   **Cons**: A complete check must handle `$ref` resolution, `oneOf`/`allOf`, nullability, moved parameters and
    response-code changes. `oasdiff` already does, and is actively released.
*   **Reason for Rejection**: A pinned `oasdiff` in CI costs one line and no runtime dependency.

### Alternative J: A short-lived sign-in cookie, to make MFA and sign-up resumable

*   **What it is:**
    - When the server issues an `mfa_token` or `signup_token`, it also sets a cookie holding it: httpOnly,
      `Secure`, `SameSite=Strict`, limited to the sign-in paths, expiring with the token.
    - The factor and sign-up endpoints accept the cookie when the body has no token.
*   **Pros**:
    - The MFA challenge and every sign-up step survive a refresh.
    - No script can read the token.
    - Request shapes don't change: it's purely additive.
*   **Cons**:
    - A security-sensitive server path on every factor endpoint (CSRF, cookie scoping, clean-up on success).
    - It solves a case, refreshing mid-MFA, whose frequency is unknown.
    - The unused `POST /register/email/resume` already resumes sign-up from a `signup_token`, but using it would mean
      keeping that token in the browser, which is the exposure this cookie avoids.
*   **Reason for Rejection (for now)**: The declared lost-state behaviour is acceptable until there's evidence. If
    the sign-in counters show many repeated attempts after the MFA or sign-up routes, this is the preferred next
    step.

--------------------------------------------------------------------------------

## Non-Functional Requirements

*   **Security & Privacy:**
    - **No new tokens in browser storage.** `history.state` holds no identifier, and no identifier is stored anywhere
      else.
    - **`login_hint`:** removed from the hosted URL on load (and from the parked copies of the request), and
      `/universal-login` and `/magic/*` send `Referrer-Policy: no-referrer`. The `/authorize` request itself still
      carries it; the docs recommend redacting it from proxy logs.
    - **Server-side guards:** `terms_required` is enforced on the server at every place a code is minted. "No access
      token before policy MFA" has a test, with user-verified passkeys exempt.
    - **Test mode:** its one new setting (`allow_loopback_http_issuer`) is refused in production.
    - **Security review:** every change to handlers, middleware, auth or storage goes through the `security-review`
      skill before commit, as `AGENTS.md` requires.
*   **Accessibility:**
    - On every step change, Back and Forward included, focus moves to the new step's heading.
    - The lost-state notice is announced politely.
    - A countdown is announced at its start and at 10 seconds, not every second.
    - The browser suite runs axe on every step.
*   **Performance:**
    - The flow code (the hook and the definitions) adds at most 8 KB gzipped, checked in the build, with no new
      runtime dependency. 8 KB is about the share of today's `UniversalLogin` chunk that the flow code replaces.
    - The sign-in counters cost one map lookup and one counter increment per request, with bounded labels (§6.1).
*   **Compatibility:**
    - **The error-shape change is the one wire change.** It lands in a 0.x minor, is listed under Breaking, and ships
      with first-party clients that read both shapes (§3.4).
    - **Behaviour changes** (server-side terms, magic-link MFA, the `interaction_required` refusal of `prompt=none`)
      are listed under Behaviour (§7.2).
    - **Everything else** is additive.
*   **Rollout:**
    - Five phases (§9), each green and on the operator's development deployment before a release.
    - The browser suite (Phase 2) gates Phase 3, and every later change to the hosted pages.
*   **Rollback:**
    - Each phase (and each Phase 1 batch) is its own commits on `main`, reverted as a unit.
    - No database migration is needed.

## Risks & Mitigations

| Risk | Impact | Mitigation | Where |
|---|---|---|---|
| A flaky browser suite blocks every pull request and release | Work stalls; people learn to ignore failures | Retries on `main` only; Playwright's flaky report on each run; a person marks `test.fixme` with an issue link; a release requires no CUJ spec marked `fixme` | §5.3 |
| CI time grows with the matrix | Slow pull requests | PR subset with 4 shards (≤ 10 min); full matrix on main (≤ 30 min) | §5.3 |
| Metric cardinality | `/metrics` grows without bound | `route` from the declared route record, `outcome` from `ErrorCode`; `client` is a registered `client_id`, `dynamic` or `none` | §6.1 |
| Collision with the design-system build | Conflicting rewrites of `UniversalLogin.tsx` | The fixed order of work | §9 |
| The pre-1.0 error-shape change | First-party clients break | auth-client reads both shapes until 0.6.0; Borrro reads codes before its move ships; each batch ships server and web together | §3.4 |
| A hosted page left open across an upgrade | Wrong messages, lost steps | Hashed assets (a reload fixes it); generic fallback text for unknown codes; versioned `history.state` | §8 |
| Email addresses in URLs and logs | Personal data in third-party logs | URL stripping (parked copies too), `Referrer-Policy` on `/universal-login` and `/magic/*`, documented redaction | §2, NFRs |
| The rewrite changes behaviour nobody wrote down | Regressions | The browser suite records today's behaviour before Phase 3 (known bugs marked as expected failures) | §5, §9 |

## Additional Resources

*   [`design-system.md`](./design-system.md): the visual system this plan sits beside.
*   What WorkOS, Clerk and Auth0 publish about hosted-page stability (read 27 Nov 2026):
    - WorkOS: [AuthKit custom CSS](https://workos.com/blog/authkit-custom-css),
      [hosted UI](https://workos.com/docs/authkit/hosted-ui),
      [customizing AuthKit flows](https://workos.com/blog/customizing-authkit-flows).
    - Clerk: [component versioning](https://clerk.com/docs/reference/components/versioning),
      [API versioning](https://clerk.com/docs/guides/development/upgrading/versioning),
      [component changelog](https://clerk.com/docs/reference/components/changelog).
    - Auth0: [Universal Login](https://auth0.com/docs/authenticate/login/auth0-universal-login/new-experience).
*   Standards:
    - [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749) (OAuth 2.0);
    - [RFC 9126](https://www.rfc-editor.org/rfc/rfc9126) (PAR);
    - [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html) (`prompt`, `login_hint`);
    - [RFC 7591](https://www.rfc-editor.org/rfc/rfc7591) (dynamic client registration);
    - [RFC 9745](https://www.rfc-editor.org/rfc/rfc9745) (`Deprecation`);
    - [RFC 7644](https://www.rfc-editor.org/rfc/rfc7644) (SCIM).
*   The code inventory behind The Problem was taken on 27 Nov 2026 at commit `0c0d5f8`. The Goldfish review reports
    (stages 5–9) are kept with the design's working notes.

## Future Improvements

*   **A sign-in funnel page in the console,** once the sign-in counters have their own store and retention (not the
    audit log).
*   **Browser error reports** (`POST /web/client-errors`), once a scrubbing design (no free text, no URLs) and storage
    are decided.
*   **`domain_hint`:** start SSO directly for an organization's verified domain, when an integrator needs it.
*   **The deprecation emitters, and a console panel listing deprecated uses,** with the first real deprecation.
*   **An upgrade preflight** (`lullaby check-upgrade --to <version>`): it checks stored custom CSS, branding, client
    settings, config and recorded deprecated uses before an upgrade that removes something. Worth building before the
    first major after 1.0.
*   **The `[behaviour]` config table,** with the first behaviour change that needs a switch.
*   **`prompt=none`:** support it (no session: `login_required`; consent needed: `consent_required`; MFA, terms or
    organization SSO needed: `interaction_required`) when an integrator asks. §2 refuses it until then.
*   **A latency check in test mode only,** using the `e2e.sh` TypeScript client.
*   **A short-lived sign-in cookie** (Alternative J), if the sign-in counters show many repeated attempts after the MFA
    or sign-up routes.
*   **A server-side sign-in transaction** (Alternative B), in a later major, if per-step server state is ever needed.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

Paths are in the Lullaby repository unless an item says otherwise. Phases follow §9. No database migration is needed.

Every item has a heading (the files and the action), a Type / Scope line and its Proposed Changes.

### Phase 1: The server contract (order A)

Items 4–9 land as three pull requests, one per batch (1a hosted sign-in routes, 1b account routes, 1c the rest). Each
batch's pull request carries its server item and its web item together, because the web code that reads a server site
changes with that site (§3.3). Item 10 closes Phase 1 after 1c. Items 11–24 do not depend on the batches, except that
items 11 and 12 land in one pull request.

#### 1. `crates/api/src/error_code.rs` (Create); `crates/api/src/main.rs` (Modify)
*   **Type / Scope:** the error-code list.
*   **Proposed Changes:**
    - `pub enum ErrorCode` with `as_str()`, `status()`, `meaning()`, `carries_retry_after()`, `audience()` (`Hosted`
      | `Account` | `Admin` | `Reserved`) and `ALL`. It derives `Clone, Copy` so it can ride on a response (item 2). It lives in
      `crates/api` because `status()` returns `axum::http::StatusCode` and `crates/common` has no `http`. `main.rs`
      gains `mod error_code;`.
    - The variants are seeded from the code strings that `ApiError` already carries: 656 calls in 86 files, listed
      with `rg -n 'ApiError::(new|coded|bad_request|unauthorized|forbidden|not_found|conflict|bad_gateway|unavailable)\('
      crates/api/src`. The four custom error types (`SignInError`, `CompleteResetError`, `DirectoryError`,
      `InternalErasureError`) and the `json!({"error": …})` bodies add their own. Each pull request in 1a–1c lists the
      codes it adds, with status, source site and audience.
    - A code's audience comes from the route that sends it.
    - The codes the hosted pages and Borrro branch on are named now, with the spelling the server and Borrro already
      use:

      | Code | Status | `retry_after` | Audience |
      |---|---|---|---|
      | `invalid_code` | 400 | | hosted |
      | `code_expired` | 400 | | hosted |
      | `mfa_expired` | 401 | | hosted |
      | `invalid_or_expired_link` (the spelling `magic_link.rs` sends) | 401 | | hosted |
      | `account_locked` | 403 | yes | hosted |
      | `rate_limited` | 429 | yes | hosted |
      | `terms_required` | 403 | | hosted |
      | `no_account` | as sent today | | hosted |
      | `password_expired` | as sent today | | hosted |
      | `no_password` | as sent today | | hosted |
      | `social_token_invalid` | as sent today | | hosted |
      | `social_provider_not_configured` | as sent today | | hosted |
      | `captcha_required`, `captcha_failed` | as sent today | | hosted |
      | `method_disabled` | as sent today | | hosted |
      | `sso_required` | as sent today | | hosted |
      | `password_login_disabled` | as sent today | | hosted |
      | `otp_unavailable` | as sent today | | hosted |
      | `invalid_grant` (OAuth) | as sent today | | hosted |
      | `password_change_expired` | 400 | | hosted |
      | `invalid_session`, `origin_refused` (`web_session.rs`) | as sent today | | account |
      | `unauthorized` | 401 | | reserved for the bodiless refusals of middleware |
      | `interaction_required`, `account_selection_required`, `request_not_supported` | none (sent in redirects) | | OAuth redirects |

      `Reserved` marks the last two rows: `unauthorized` is sent only by `json_for_bare_errors`, and the redirect
      codes are not sent as a JSON body. The generated `errors.md` lists `Reserved` codes apart.
      `password_change_expired`, `invalid_session` and `origin_refused` are added to the list because web code branches
      on them today (item 5).
    - Rules: when one code has two statuses today, the 400 use keeps the name and the other use gets a new code in the
      batch that finds it. "As sent today" means the batch writes down the one status the site sends. The codes the
      docs listed but that never existed (`2fa_required`, `invalid_2fa_code`, `invalid_pkce`, `user_exists`) are not
      added.
    - Tests in `error_code.rs`: every code has one status; `ALL` has no duplicates; a source scan fails when
      `ErrorCode::Unauthorized` appears in any file under `crates/api/src/handlers/` or in `middleware.rs`, so
      `unauthorized` stays the code of bodiless refusals. The scan follows the precedent of the existing test that
      fails on a raw `.route(` in `routes.rs`.

#### 2. `crates/api/src/error.rs` (Modify)
*   **Type / Scope:** the API error type and the bare-error layer.
*   **Proposed Changes:**
    - `ApiError` holds an `ErrorCode`. The new constructor `ApiError::from_code(code, message)` takes its status from
      `ErrorCode::status()`, and its body is `{"error": code, "message"}` plus extras.
    - The old constructors (`new`, `coded`, `into_coded`, `bad_request`, `unauthorized`, `forbidden`, `not_found`,
      `conflict`, `bad_gateway`, `unavailable`) stay as `#[doc(hidden)]` shims that produce today's body, so the crate
      builds after every batch. Item 10 deletes them.
    - `with_retry_after(seconds)` follows `CodedError::retry_after` in `handlers/coded_error.rs`: it sets the body
      field `retry_after` and the `Retry-After` header. Other extras keep using `with_field`.
    - `into_response` inserts the `ErrorCode` into the response extensions, so the counters layer (item 44) reads it
      without parsing the body.
    - `json_for_bare_errors` answers `{"error": code, "message": reason}` for each bare status: 401 `unauthorized`, 403
      `forbidden`, 404 `not_found`, 405 `method_not_allowed`, 429 `rate_limited` (with the `Retry-After` header copied
      into `retry_after`), 503 `service_unavailable`, other 5xx `internal_error`, and the lower-cased reason with
      underscores for any other status.
    - The module comment documents the one shape and its exceptions (OAuth, SCIM, `/v1/security/*`).
    - Tests: `a_bare_error_gets_a_json_reason` in `bare_error_tests` expects the new body. The tests module's
      `client_errors_use_the_plain_error_shape` and `a_coded_error_sends_its_code_and_its_message` keep covering the
      shims until item 10 rewrites them for `from_code`. A new test checks `with_retry_after` and the response
      extension.

#### 3. `crates/api/src/openapi.rs` (Modify); the `#[utoipa::path]` annotations under `crates/api/src/handlers/` (Modify); `packages/auth-client/openapi*.json` (Regenerate)
*   **Type / Scope:** OpenAPI documents and route coverage.
*   **Proposed Changes:**
    - Rename `ApiErrorCoded` to `ErrorBody` and give its `error` field the enum values from `ErrorCode::ALL`; the 21
      references change with it. `ApiErrorPlain` stays until item 10 deletes it. `CodedError` and `OAuthError` stay as
      the two documented exceptions.
    - Each batch rewrites the annotations of the files it converts: `ApiErrorPlain` and `ApiErrorCoded` become
      `ErrorBody`, and `response = EmptyRefusal` becomes `body = ErrorBody`, because bodiless refusals now carry the
      body of item 2.
    - `openapi_has_the_four_error_schemas` becomes `openapi_has_the_error_schemas`: it asserts `ErrorBody`,
      `CodedError` and `OAuthError`, and that `ApiErrorPlain` and the `EmptyRefusal` response are gone (this holds from
      item 10).
    - `/magic-link/send` and `/magic-link/verify` join `ApiDoc`. `APP_CALLED_PREFIXES` gains `/magic-link/`,
      `/sso/handoff`, `/sso/:org_slug/start`, `/recovery/`, `/legal/notices` and `/organizations/invitations/`, the
      routes the hosted pages call.
    - Route coverage extends the existing `every_app_called_route_is_documented`; there is no new test file. The
      decision it encodes:
      - hosted and app-called routes are in the public document. `public_document_has_no_admin_or_internal_path`
        bans `/organizations`, so it gains one exception, the exact route `POST /organizations/invitations/:token/accept`;
      - every `RouteClass::Service` route (`/internal/*`) is in `InternalApiDoc` (a new assertion);
      - console `/admin/*` routes stay undocumented. `RouteClass::Admin` in `ClassedRoutes` is that declaration, and a
        new assertion fails if a document names an `Admin` route.
    - Regenerate with `UPDATE_OPENAPI=1 cargo test -p lullaby-api openapi`.

#### 4. Batch 1a, server: hosted sign-in routes in `crates/api/src/` (Modify)
*   **Type / Scope:** the error contract on the routes people sign in through.
*   **Files:** under `handlers/`:
    - `login.rs`, `otp.rs`, `email_otp.rs`, `phone.rs`, `passkey_login.rs`, `passkey.rs`, `totp.rs`, `backup.rs`,
      `identify.rs`, `magic_link.rs`, `social.rs`, `upstream.rs`, `refresh.rs`, `logout.rs`;
    - `register.rs`, `register_email.rs`, `password.rs` (the email reset and `CompleteResetError`),
      `password_reset.rs`, `password_change.rs`, `recovery_ladder.rs` (the public `/recovery/*` handlers),
      `recovery_hold.rs`;
    - `org_sign_in.rs`, `sign_in_experience.rs`, `mfa_policy.rs`, `sso.rs`, `sso_handoff.rs`, `sso_link.rs`;
    - `consents.rs` (`pending_notices`), `organizations.rs` (`accept_invitation`), `authorize.rs` (the error bodies of
      `authorize_login` and `authorize_with_token`);
    - and in the crate root: `middleware.rs`, `protection.rs`, `ratelimit.rs`, `web_session.rs`.
*   **Proposed Changes:**
    - The inventory is `rg -n 'ErrorResponse \{|ApiError::|json!\(\s*\{\s*"error"' crates/api/src`, plus the four
      custom error types. The pull request description lists every file the command finds in the batch's scope.
    - Every `(StatusCode, Json(ErrorResponse { error: … }))`, `json!({"error": …})` and `ApiError` constructor call
      becomes `ApiError::from_code(code, message)`.
    - `register::ErrorResponse` moves into `error.rs` as `LegacyErrorResponse`, and the 27 files that write
      `use super::register::ErrorResponse;` import it from there. The sites that still build it (batches 1b and 1c)
      keep working. The struct definitions in `register.rs` and `recovery_ladder.rs` are removed in this batch.
    - `sign_in_experience::plain_error` and `SignInError::{Plain, RetryAfter}` are deleted. `SignInError` holds an
      `ApiError` and the organization-policy refusal, and `social.rs`'s match on the deleted variants changes with it.
    - The lockout changes in `login.rs::gate_from`: the password route answers `account_locked` (403) and the phone
      route `rate_limited` (429), each with `retry_after`, replacing "Try again in N seconds". `lockout_tests.rs`
      asserts the codes and `retry_after` where it asserts the sentences today (lines 88, 98, 143 and 190).
    - 429 answers from `ratelimit.rs` and `protection.rs` use `ErrorCode::RateLimited` with `retry_after` in the body
      and the header.
    - The authorize POST's English bodies (`Invalid or expired token`, `Invalid client_id`, `Invalid redirect_uri`,
      `invalid_scope`) get codes; the existing `consent_required` body keeps its spelling.
    - Sites that answer a code in item 1's table use that name.

#### 5. Batch 1a, web: the hosted pages' error helpers (Modify)
*   **Type / Scope:** web code that reads the sites item 4 converts. It lands in the same pull request.
*   **Files:** `web/src/lib/errors.ts`, `web/src/lib/api-helpers.ts`, `web/src/lib/oauth.ts`,
    `web/src/lib/errors.test.ts`; the ten page files `rg -l 'friendlyError|isMfaExpired|isNoPasswordError|isPasswordResetRequired|parseLockoutSeconds|codeOf' web/src`
    finds today (`UniversalLogin.tsx`, `MagicLink.tsx`, `auth/EmailVerify.tsx`, `auth/PasswordReset.tsx`,
    `auth/PasswordResetComplete.tsx`, `auth/PhonePasswordReset.tsx`, `auth/RecoverAccount.tsx`,
    `auth/RecoverCancel.tsx`, `auth/SsoConfirm.tsx`, `auth/SsoFinish.tsx`); `web/src/i18n/en.ts`, `hi.ts`.
*   **Proposed Changes:**
    - `describeError` and `serverText` look the code up as `error.<code>` in `CATALOGUES[getLocale()]` for every
      locale, English included (`translate()` returns `undefined` for English, so it cannot serve this lookup), and
      fill `{wait}` from `retry_after` with a duration written by `Intl.RelativeTimeFormat` in the page's locale.
      `waitText` is deleted. The fallback order is: the catalogue, `consoleErrorText`, `SERVER_TEXT[message]`,
      `message`, then the fallback text.
    - `friendlyError`, `isMfaExpired`, `isNoPasswordError`, `isPasswordResetRequired` and `parseLockoutSeconds` are
      deleted from `api-helpers.ts`. `codeOf` is merged into `errorCode` in `errors.ts` (its callers in
      `UniversalLogin.tsx`, `SsoConfirm.tsx`, `SsoFinish.tsx` and `api-helpers.ts` itself change). The callers use
      `describeError` or compare `errorCode(err)`.
    - `retryAfterSeconds` reads `retry_after` (or `err.retryAfter`) on any status, not only 429.
      `isPasswordChangeTokenExpired` compares `errorCode(err)` with `password_change_expired`.
    - `SERVER_TEXT`'s `invalid_session` and `origin_refused` entries (the codes `web_session.rs` sends) move to
      catalogue keys `error.invalid_session` and `error.origin_refused`.
    - A password the policy refuses keeps the server's text, whose rules are joined with `;`
      (`UniversalLogin.tsx` splits it on `;` in two places). It gets its own code, named in this batch and added to
      item 1's table, so the page branches on the code and not on the `;`.
    - `oauth.ts`: `completeOAuthFlow` throws an `ApiError` (built with `errorFromResponse`) instead of a plain `Error`,
      so `describeError` can read the code; `consent_required` still returns the consent URL.
    - `en.ts` and `hi.ts` gain `error.<code>` text for every `hosted` and `account` code this batch adds, plus
      `error.network`. The only catalogues are `en.ts` and `hi.ts`.
    - Tests: `errors.test.ts` covers the lookup, the fallback order and `retry_after` on a 403.

#### 6. Batch 1b, server: account routes in `crates/api/src/handlers/` (Modify)
*   **Type / Scope:** the error contract on the signed-in person's own account routes.
*   **Files:** `credentials.rs`, `merge.rs`, `recovery_contacts.rs`, `account.rs`, `profile.rs`, `step_up.rs`,
    `reauth.rs`, `email_change.rs`, `email.rs`, `phone_attach.rs`, `devices.rs`, `activity.rs` and every other handler
    behind `auth_middleware` that serves `/account/*`, `/profile`, `/sessions`, `/2fa/*`, `/credentials`, `/merge` or
    `/phone/*`, taken from the item 4 inventory command and listed in the pull request. The `/v1/security/*` handlers
    keep their nested shape.
*   **Proposed Changes:**
    - The same conversion as item 4, with the `account` audience.
    - The `ErrorResponse` structs in `credentials.rs`, `merge.rs` and `recovery_contacts.rs` are deleted.
    - Sites whose message is also their code (`step_up_required`, `admin_mfa_required`) are converted in batch 1c
      with the console helpers that read them.

#### 7. Batch 1b, web: the account pages (Modify)
*   **Type / Scope:** web code that reads the sites item 6 converts. It lands in the same pull request.
*   **Files:** `web/src/pages/account/`, `web/src/lib/api/` and the account helpers in `web/src/lib/api-helpers.ts`.
*   **Proposed Changes:**
    - Any remaining comparison of `err.message` with a sentence or code becomes `errorCode(err)`. The pull request lists
      the sites found with `rg -n 'message (===|!==)|message\.includes|\.test\((err|e)\.message' web/src/pages/account web/src/lib`.
    - `error.<code>` catalogue text for the `account` codes the batch adds.

#### 8. Batch 1c, server: all remaining routes in `crates/api/src/handlers/` (Modify)
*   **Type / Scope:** the error contract on every other route that builds an English error body.
*   **Files:** every other file the item 4 inventory finds (`groups.rs`, `impersonate.rs`, `device.rs`,
    `console_guard.rs`, `admin_users.rs`, the `org_*` and `sso_*` console handlers and the rest), except the OAuth,
    SCIM and `/v1/security/*` handlers.
*   **Proposed Changes:**
    - The same conversion, with the `admin` audience (and `hosted` for `device.rs`, whose page is hosted).
    - `console_guard.rs`, `admin_users.rs` and `device.rs` send `"unauthorized"` with a body today. Each gets its own
      code (for example `console_session_required`), so `unauthorized` stays reserved (item 1).
    - Sites whose message is also their code (`step_up_required`, `admin_mfa_required`,
      `admin_mfa_sign_in_required`, `console_session_required`) move to `message` text of their own.

#### 9. Batch 1c, web: the console's error helpers (Modify)
*   **Type / Scope:** web code that reads the sites item 8 converts. It lands in the same pull request.
*   **Files:** `web/src/lib/api/console.ts` (`consoleErrorText`), `web/src/lib/errors.ts` (`SERVER_TEXT`),
    `web/src/lib/api-helpers.ts` (`adminErrorText`, `AdminApiError`, `HOOK_EVENTS`),
    `web/src/pages/dashboard/user-parts/SecurityTab.tsx`, the files `rg -l 'adminErrorText|AdminApiError|consoleErrorText|serverText|SERVER_TEXT' web/src` finds (24 today),
    `web/src/pages/dashboard/Webhooks.tsx`, `web/src/pages/dashboard/Webhooks.test.tsx`.
*   **Proposed Changes:**
    - `consoleErrorText`, `adminErrorText` and `SERVER_TEXT` look at `errorCode(err)` instead of `err.message`. They stay
      English, as the console does. `AdminApiError` keeps the body and takes its `code` from `body.error` when
      `body.message` is present (its `code` getter already does this), and `adminErrorText` reads that.
    - `SecurityTab.tsx` (line 58) compares `errorCode(err)` with `step_up_required` instead of `err?.message`.
    - `HOOK_EVENTS` and its fallback are deleted. When `GET /admin/webhooks/events` fails, `Webhooks.tsx` shows the
      error with a retry. The test asserts that `Security.Alert` is offered.

#### 10. `crates/api/src/error.rs` (Modify); `crates/api/src/openapi.rs` (Modify); the remaining `ErrorResponse` and `ApiErrorPlain` users (Modify)
*   **Type / Scope:** Phase 1 closing item. It lands after batch 1c.
*   **Proposed Changes:**
    - The hidden constructor shims and `LegacyErrorResponse` are deleted, and `ApiError` loses its `coded` flag.
    - A test, `legacy_error_names_are_gone`, scans `crates/api/src` and fails if `LegacyErrorResponse`, `into_coded`
      or a status-named constructor (`ApiError::bad_request(` and the others of item 2) reappears.
    - The `error.rs` tests that covered the shims are rewritten for `from_code`.
    - `ApiErrorPlain` and the `EmptyRefusal` response are deleted from `openapi.rs`, and the three documents are
      regenerated.

#### 11. `crates/api/src/handlers/authorize.rs`, `crates/api/src/handlers/par.rs`, `crates/api/src/handlers/consents.rs`, `crates/api/src/handlers/social.rs` (Modify)
*   **Type / Scope:** `GET` and `POST /authorize`, PAR, and the terms check.
*   **Proposed Changes:**
    - `AuthorizeRequest` (a struct in `authorize.rs`) gains `login_hint` (forwarded when it has at most 320 characters)
      and `screen_hint` (`sign-in` or `sign-up`; any other value is dropped). The no-session branch of `authorize`
      forwards both in the `/universal-login?…` URL it builds, as it does for `organization` and `ui_locales`.
    - `prompt` follows §2: `none` is refused with `interaction_required`; `select_account` with
      `account_selection_required`. `prompt=login` and `prompt=consent` are unchanged (`must_show_login`,
      `force_consent`). A `request` parameter is refused with `request_not_supported`. The ignored parameters sit in a
      constant `IGNORED_PARAMS` beside `AuthorizeRequest`.
    - `par.rs`: `PushedAuthRequest`, the `par_data` JSON built in `pushed_authorization_request`, and the copy block
      in `authorize` (the `par_data["…"]` assignments) carry every §2 parameter, which they do not today (`prompt`, `organization` and `ui_locales` are dropped). A
      pushed `request` is refused with `request_not_supported`.
    - **The terms check.** `consents.rs` gains one helper, `require_terms_accepted(state, user_id, client_id)`, built
      from the logic `pending_notices` already has (the client's `sign_up.requires_terms`, and a current terms notice
      the person has not accepted), which `pending_notices` now calls too. It refuses with `terms_required`. It is
      called before each of the five places that build an `AuthorizationCode` today:
      - `generate_auth_code`, which `GET /authorize` calls for a first-party client and for a client with existing
        consent;
      - `authorize_with_token`, in its first-party branch and in its existing-consent branch (`POST /authorize`);
      - `authorize_consent`, before it grants consent and mints the code;
      - `social.rs::complete_web_social_link`, the browser social sign-in that mints a code for a waiting app.

      `GET /authorize` and the social callback have no JSON channel, so there the refusal redirects to the hosted
      sign-in page with the request, where the page's terms step runs. On `POST` it answers `403 terms_required`. A
      source-scan test fails if an `AuthorizationCode {` literal appears outside a function that calls the helper.
    - Routes that issue tokens directly to native apps (`/email/otp/verify`, `/social/token` and the like) are not
      checked: terms stay the app's job there, as `consents.rs` intends.
    - The stale "SolidJS" comments go (`authorize.rs` lines 225 and 282, `routes.rs` lines 186 and 1758).

#### 12. `crates/api/src/security_headers.rs` (Modify); `web/src/lib/oauth.ts`, `web/src/pages/UniversalLogin.tsx`, `web/src/pages/MagicLink.tsx`, `web/src/pages/auth/SsoFinish.tsx`, `web/src/lib/api-helpers.ts` (Modify)
*   **Type / Scope:** `login_hint` on the hosted page, and the web handling of `terms_required`. It lands in the pull
    request of item 11.
*   **Proposed Changes:**
    - `security_headers_middleware` sends `Referrer-Policy: no-referrer` for `/universal-login` and `/magic/*`, beside
      the paths it already covers (`/org-setup`, `/setup/*`, `/recover/cancel`, `/recovery/hold/*`).
    - The web already parses `login_hint` (`getOAuthParams`) and pre-fills identify with it. This item adds the
      removal: on load, `UniversalLogin.tsx` reads the hint into state and replaces the URL without it.
      `oauthToSearch` no longer writes `login_hint`, and `rememberOAuthState` (the magic-link copy in `localStorage`)
      and `beginSsoFlow` (the SSO copy in `sessionStorage`) park the request without it, so no stored copy carries it.
    - `terms_required`: `UniversalLogin.tsx` and `SsoFinish.tsx` route it to their existing terms step. `MagicLink.tsx`
      shows a terms view like `SsoFinish.tsx`'s (`fetchRequiredTerms`, `acceptTerms`, then `completeOAuthFlow`
      again), so no page shows a raw refusal. Phase 3 replaces the three copies with `finish/terms`.
    - The `login_hint` `test.fail` in the browser suite clears here (item 30).

#### 13. `crates/api/src/handlers/authorize_params_tests.rs` (Create); `crates/api/src/handlers/mod.rs` (Modify)
*   **Type / Scope:** Rust tests (the in-process harness, `crates/api/src/test_support.rs`).
*   **Proposed Changes:**
    - `mod.rs` gains the `#[cfg(test)] mod authorize_params_tests;` line.
    - One test per row of §2 carries the parameter from `/authorize` to the `Location` header of the redirect, and
      one test per `prompt` answer.
    - `terms_required` is tested at each place item 11 names: `GET /authorize` (first-party and existing consent),
      `POST /authorize` (both branches), `POST /authorize/consent` and the browser social callback.
    - The test reads `contracts/authorize-params.txt`, so a parameter listed there without a test fails.

#### 14. `crates/api/src/handlers/mfa_policy.rs` (Modify, tests); `crates/api/src/handlers/adaptive_mfa.rs` (Modify, tests)
*   **Type / Scope:** the rule "no access token exists until policy MFA is satisfied" (§1.2).
*   **Proposed Changes:**
    - A new test in `mfa_policy.rs`'s `tests` module (it takes `ROW_LOCK`, like its neighbours) extends the existing
      coverage and reuses `adaptive_mfa.rs`'s `redeem_link` helper for the magic-link case.
    - **First factors covered:** password, phone password, email code, SMS code, `/otp/verify`, magic link, social
      (`/social/token`), upstream, LDAP and `/register/email/complete`.
    - **Exemption:** a passkey assertion with user verification counts as two factors by product decision
      (`passkey_login.rs`, the comment above `complete_login`), so it is tested as the one first factor that may
      return tokens.
    - **Setup:** MFA is required in two ways, through `sign_in_experience.mfa.policy` set to `mandatory`, and through
      an organization with `is_mfa_required` that owns the account's verified email domain.
    - **Assertions:** the response has no `access_token`, and carries an `mfa_token` with `requires_mfa` or
      `enrollment_required`.

#### 15. `crates/api/src/handlers/metrics.rs` (Modify)
*   **Type / Scope:** metrics.
*   **Proposed Changes:** `lullaby_info{version}` reads `env!("CARGO_PKG_VERSION")` instead of the literal `1.0.0`.

#### 16. `crates/common/src/branding/css.rs` (Modify); `docs/designs/design-system.md` §6 (Modify)
*   **Type / Scope:** the custom CSS validator, and the page ids.
*   **Proposed Changes:**
    - `pub const PAGES: &[&str]` sits beside `PARTS`, `STATES` and `VARIANTS`. It is the one list of `data-lx-page` ids;
      the validator, the exporter (item 18's `css.txt`) and the web type (item 38) use it. `CONTRACT_VERSION` stays 2.
    - The page map (which hosted page carries which id), kept as a comment next to `PAGES` and mirrored in
      `web/src/lib/pages.ts` (item 38):
      - `UniversalLogin`, `SsoFinish`, `SsoConfirm`, `AppHandoff` → `sign-in`;
      - `EmailVerify` → `sign-up`;
      - `PasswordReset`, `PhonePasswordReset`, `PasswordResetComplete`, `RecoverAccount`, `RecoverCancel` → `recovery`;
      - `DevicePage` → `device`;
      - `ConsentPage` → `consent`;
      - `OrgSetup` → `org-setup`;
      - `Invite` → `invitation`;
      - `MagicLink` → `magic-link`;
      - `mfa` is set while the `mfa` flow runs, on whichever page hosts it (Phase 3); until then the MFA steps carry
        their page's id;
      - `signed-out` is reserved for design-system Phase 4.
    - **Selector rule:** `[data-lx-page="<id>"]` is accepted only as an ancestor qualifier in front of a
      `[data-lx-part]` selector, and refused as the last compound, so `[data-lx-page="sign-in"] { display: none }`
      cannot hide the protected `security` part. An unknown id is refused.
    - Tests: an allowed ancestor use, a last-compound use refused, an unknown page refused.
    - The companion doc's §6 lists `data-lx-page`, `PAGES` and the selector rule.

#### 17. `contracts/` (Create)
*   **Type / Scope:** committed lists (§4.1).
*   **Proposed Changes:**
    - The Phase 1 files of §4.1: `authorize-params.txt`, `hook-events.txt`, `css.txt` (parts, states, variants and
      pages), `tokens.txt`, `auth-client.txt`, `metrics.txt` and `hosted-pages.txt`, in the §4.1 format (`name<TAB>
      attributes`, sorted, `#` comments).
    - `deprecations.toml`: empty, with a commented example.
    - `errors.json`: the code list of item 20, written by the docs test.
    - `README.md`: the lifecycle (§4.3), the warning table, and `UPDATE_CONTRACTS=1`.
    - The before-1.0 lists of §4.1 (webhook payload schemas, config keys and environment variables, headers, OIDC
      claims, scopes and discovery) are not created here. Item 48 adds each once a typed source exists.

#### 18. `crates/api/src/contracts_tests.rs` (Create); `crates/api/src/main.rs` (Modify)
*   **Type / Scope:** Rust tests and the Rust-side exporters.
*   **Proposed Changes:**
    - `main.rs` gains `#[cfg(test)] mod contracts_tests;`.
    - Each Rust-owned list is generated from its source and compared with its file, applying §4.2 and §4.3:
      - `authorize-params.txt` from a constant list beside `AuthorizeRequest` (item 11);
      - `hook-events.txt` from `HookEvent::ALL` (`crates/common/src/webhook.rs`);
      - `css.txt` from `PARTS`, `STATES`, `VARIANTS` and `PAGES` in `css.rs`;
      - `metrics.txt` by rendering `/metrics` in the test and reading the metric names and labels from the output;
      - `hosted-pages.txt` from `brand_page.rs`: the paths `page_label` answers for move into one constant that
        `page_label` reads, and the test exports that constant. `web/src/lib/document-title.ts`'s `pageLabelOf` is
        checked against the committed file by a vitest (item 19), so there is no third list.
    - A name added in the code but missing from its file fails with "add it (`UPDATE_CONTRACTS=1`)". A name in the file
      but gone from the code fails unless `deprecations.toml` allows it (§4.3).
    - `deprecations.toml` is parsed: valid surfaces and versions, and `deprecated_on` at least 90 days before any
      removal once the workspace version is 1.0 or later (§4.3).
    - The test writes `target/oasdiff-ignore.txt` from `deprecations.toml` for item 22.

#### 19. `web/scripts/export-contracts.mjs` (Create); `web/scripts/gen-tokens.mjs` (Modify); `web/src/lib/pages.test.ts` (Create); `web/package.json` (Modify)
*   **Type / Scope:** web-owned lists.
*   **Proposed Changes:**
    - `gen-tokens.mjs` already exports its tables (`scales`, `aliases`). `export-contracts.mjs` builds `tokens.txt`
      from them, one line per public `--lx-*` token, with the names in `aliases` marked `alias`.
    - It compares the result with `contracts/tokens.txt`, with the same messages and `UPDATE_CONTRACTS=1`.
    - `pages.test.ts` (a vitest) asserts that `pageLabelOf` answers for every path in `contracts/hosted-pages.txt` and
      that item 38's `PAGE_IDS` equal the `page` lines of `contracts/css.txt`.
    - `npm run check:contracts` runs the script. It joins `check:design` in the CI web job and the Docker web stage
      (item 22).

#### 20. `crates/api/src/docs_tests.rs` (Modify); `web/src/lib/i18n.test.ts` (Modify); `site/content/docs/reference/errors.mdx` (Generated); `contracts/errors.json` (Generated)
*   **Type / Scope:** the generated error reference.
*   **Proposed Changes:**
    - The test renders `errors.md` from `ErrorCode::ALL`: the shape, `retry_after`, the exceptions, then one row per code
      with status, audience and meaning. It compares the render with the committed file; `UPDATE_DOCS=1` rewrites it.
    - The same run writes `contracts/errors.json` (`code`, `status`, `audience`). It lives in `contracts/` because the
      Docker web stage copies that directory and not `docs/`.
    - `web/src/lib/i18n.test.ts` gains a check that reads `contracts/errors.json` and fails when a `hosted` or
      `account` code has no `error.<code>` entry in any catalogue (`en.ts` and `hi.ts`). This item lands after batch 1c, when every code has its text.

#### 21. `site/content/docs/operations/rate-limiting.mdx`, `site/content/docs/api/oauth.mdx`, `site/content/docs/reference/responses.mdx` (Modify)
*   **Type / Scope:** docs.
*   **Proposed Changes:**
    - `rate-limiting.md`: one description of the 429 body.
    - `oauth.md`: §2's parameter table, with the advice to redact `login_hint` from proxy logs.
    - `responses.md`: the one error shape and its exceptions.

#### 22. `.github/workflows/ci.yml` (Modify); `Dockerfile` (Modify); `packages/auth-client/package.json` (Modify)
*   **Type / Scope:** CI and the image, for the contract checks.
*   **Proposed Changes:**
    - The web job adds `npm run typecheck` (missing today), `npm run check:design` (also missing from CI) and
      `npm run check:contracts`.
    - A new `oasdiff` job runs on pull requests only (`if: github.event_name == 'pull_request'`), with
      `actions/checkout` at `fetch-depth: 0`. It installs `oasdiff` the way the `test` job installs OpenFGA: a pinned
      release, downloaded with its checksum file and verified with `sha256sum -c`. For each of the three documents
      (`packages/auth-client/openapi.json`, `openapi.internal.json`, `openapi.management.json`) it writes the
      base version with `git show ${{ github.event.pull_request.base.sha }}:<path>`. The job first runs
      `cargo test -p lullaby-api contracts_tests` (which needs no database) to write `target/oasdiff-ignore.txt`
      (item 18), then runs `oasdiff breaking base.json head.json --fail-on ERR --err-ignore target/oasdiff-ignore.txt`
      for each document. A push has no base, so the job does not run there.
    - `packages/auth-client`'s `build` already runs `scripts/check-dist.mjs`, and the CI `auth-client` job runs
      `npm run build`, so item 24's export check runs there with no new step.
    - `Dockerfile`: the web stage copies `contracts/` (`COPY contracts/ ./contracts/`) and the rust stage copies it
      too (`COPY contracts/ contracts/`), because `contracts_tests.rs` reads it. The web stage's check line becomes
      `npm run typecheck && npm test && npm run check:design && npm run check:contracts`.

#### 23. `CHANGELOG.md` (Modify)
*   **Type / Scope:** release notes.
*   **Proposed Changes:**
    - **Breaking:** the one error shape, and the lockout split into `account_locked` and `rate_limited`.
    - **Behaviour:** `terms_required`; `prompt=none` refused with `interaction_required`.
    - **Added:** `login_hint`, `screen_hint`.
    - **Fixed:** the version metric and the event-list fallback.

#### 24. `packages/auth-client/src/errors.ts`, `packages/auth-client/test/errors.test.ts`, `packages/auth-client/scripts/check-dist.mjs`, `packages/auth-client/CHANGELOG.md`, `packages/auth-client/package.json` (Modify)
*   **Type / Scope:** the published client, at version 0.5.0.
*   **Proposed Changes:**
    - `AuthApiError.isTokenRefusal` (a getter in `errors.ts`) accepts the old 401 body (`{"error":"Unauthorized"}`) and
      the new one, and keeps its empty-body and `token_stale` matches. The new match requires the body keys to be
      exactly `{error, message}` with `error === "unauthorized"`, so a 401 with another code (a wrong code, a locked
      account) is an answer, not a token refusal.
    - `errors.test.ts` replays both bodies, and a 401 that carries `invalid_credentials`.
    - `check-dist.mjs` also lists the exports of each entry point (`index`, `web/index`, `ui/index`, `native/index`)
      from the built files and compares them with `contracts/auth-client.txt`, with `UPDATE_CONTRACTS=1` to write it.
    - `CHANGELOG.md` records 0.5.0 and states that the old-body fallback is removed in 0.6.0.

#### 25. Borrro (separate repository, `borrro-mobile/`; before Borrro's move to Lullaby ships)
*   **Type / Scope:** first-party client.
*   **Proposed Changes:**
    - `borrro-mobile/src/features/auth/flow/helpers.ts`: `codeOf` maps `LullabyError.error` (which already holds
      Lullaby's `error` field) to Borrro's `AuthErrorCode` by item 1's table, and `PATTERNS` is deleted. It starts after
      batch 1a lands, because 1a sends the codes. Borrro's extra codes (`captcha_failed`,
      `social_provider_not_configured`, `invalid_grant`) are in that table.
    - `helpers.test.ts` replays Lullaby's error answers through its `refusal` helper, with the new bodies.
    - The work is tracked in Borrro's `brain/` auth notes (`brain/02 Architecture/Auth and identity.md`), linked from
      this item.

### Phase 2: The browser suite (order B)

#### 26. `scripts/lib/server.sh` (Create); `scripts/smoke.sh` (Modify)
*   **Type / Scope:** shared server bootstrap, extracted from `smoke.sh`.
*   **Proposed Changes:**
    - `scripts/smoke.sh` already does what the suite needs: it refuses a database not named `lullaby_test_*`, drops and
      creates the database, starts a private `redis-server`, runs the binary from `/` with `LULLABY_CONFIG`, and waits
      for `/health`. That code moves into `scripts/lib/server.sh`, and `smoke.sh` sources it.
    - The interface is `start <port> <db_url> <config_dir>` and `stop <port>`. `start` expects `<config_dir>/config.toml`
      and, when present, `<config_dir>/static`; it creates the database, starts redis on `port + 100`, starts the
      server and records the process ids in `<config_dir>/pids`. `stop <port>` stops them and drops the database.
    - `smoke.sh` keeps its own checks and its `SMOKE_*` variables. `e2e.sh` is left as it is.

#### 27. `crates/common/src/config.rs` (Modify); `crates/api/src/handlers/login.rs`, `adaptive_mfa.rs`, `sign_in_breach.rs` (Modify); `crates/api/src/test_support.rs` (Modify); `config.toml` (Modify)
*   **Type / Scope:** a configuration key for the MFA challenge time.
*   **Proposed Changes:**
    - `SecurityConfig` gains `mfa_challenge_ttl_secs` beside `otp_ttl_secs`, with
      `#[serde(default = "default_mfa_challenge_ttl")]` returning 300 (the value of `MFA_CHALLENGE_TTL` today). The
      three files that read `login::MFA_CHALLENGE_TTL` read the key from the config instead, and the constant is
      removed. `test_support.rs`, which builds a `SecurityConfig` literal, sets it.
    - `config.toml` lists `mfa_challenge_ttl_secs = 300` beside `otp_ttl_secs`.
    - The browser suite's configuration sets short `otp_ttl_secs`, `lockout_duration_secs` and `mfa_challenge_ttl_secs`;
      it adds no test-mode setting for time.
    - A config test checks the default and a custom value.

#### 28. `crates/common/src/config.rs` (Modify); `crates/api/src/handlers/sso_oidc.rs` (Modify); `site/content/docs/operations/test-mode.mdx` (Modify)
*   **Type / Scope:** one test-mode setting, `allow_loopback_http_issuer`.
*   **Proposed Changes:**
    - `TestModeConfig` (which has `deny_unknown_fields`) gains `allow_loopback_http_issuer: bool`, default false, env
      `TEST_MODE_ALLOW_LOOPBACK_HTTP_ISSUER` read with `env_flag`. `problems(production)` refuses it on production
      even when no identifier is set, as it does for the other `[test_mode]` fields.
    - The `configure_oidc` route in `sso_oidc.rs` passes `state.config.test_mode.allow_loopback_http_issuer` where it
      passes `false` today to `configure(…, allow_http)`. With the setting, an organization's OIDC provider may be a
      second Lullaby over loopback `http`. The implementer confirms in the same change that the provider's discovery
      fetch (`crates/auth/src/net_guard.rs` and the fetch in `sso_oidc.rs`) also accepts loopback under the setting.
    - Unit tests cover the refusal on production and the route's use of the setting.
    - `test-mode.md` documents the setting.

#### 29. `web/e2e/playwright.config.ts`, `web/e2e/global-setup.ts`, `web/e2e/capture.ts`, `web/e2e/axe.ts`, `web/e2e/fixtures/` (Create); `web/scripts/axe.mjs` (Create); `web/scripts/shots.mjs` (Modify)
*   **Type / Scope:** the harness.
*   **Proposed Changes:**
    - **Projects:** the six Playwright projects use these devices:

      | Project | Device |
      |---|---|
      | `chromium-desktop` | `devices['Desktop Chrome']` |
      | `chromium-phone` | `devices['Pixel 7']` |
      | `firefox-desktop` | `devices['Desktop Firefox']` |
      | `firefox-phone` | `devices['Desktop Firefox']` with a 390×844 viewport (Firefox has no `isMobile`) |
      | `webkit-desktop` | `devices['Desktop Safari']` |
      | `webkit-phone` | `devices['iPhone 14']` |

      `E2E_MATRIX=pr` selects `chromium-desktop` and `webkit-phone`; `full` selects all six; the local default is
      `webkit-desktop`.
    - **Setup:** `global-setup.ts` builds the web app to `<config_dir>/static` with
      `npx vite build --outDir <config_dir>/static --emptyOutDir`, so the tracked `static/` is untouched. It writes
      `<config_dir>/config.toml` (short `otp_ttl_secs`, `lockout_duration_secs` and `mfa_challenge_ttl_secs`; one
      `[[clients]]` entry for a test PKCE client) and starts the main server on port 3105 with
      `scripts/lib/server.sh start 3105 <db_url> <config_dir>` (database `lullaby_test_e2e`). It starts a second
      Lullaby on port 3106 (database `lullaby_test_e2e_idp`) as the organization's OIDC provider.
    - **Environment:** `DEPLOYMENT_NAME=development`, `ADMIN_MFA_REQUIRED=false` (as `smoke.sh` sets it, so the seeded
      Owner can use the console), and `EMAIL_WEBHOOK_URL`, `EMAIL_WEBHOOK_SECRET`, `SMS_WEBHOOK_URL` and
      `SMS_WEBHOOK_SECRET` pointed at the capture server. `[test_mode]` gives the per-test identities
      (`<test-id>+e2e@example.test`) a fixed email code for sign-in and sign-up, and sets `allow_loopback_http_issuer`.
      Every other message (recovery codes, step-up codes, magic links, SMS codes, and the Owner's codes, because the
      Owner's address is outside the test-mode pattern) goes to the capture server.
    - **`capture.ts`:** verifies the Standard Webhooks signature of each message (the scheme Lullaby's signed-webhook
      providers use) and keeps messages per recipient. Tests read email codes, step-up codes, magic links and SMS codes
      from it.
    - **Rate limits:** each test sends its own `X-Real-IP` through the context's `extraHTTPHeaders`. `client_ip.rs`
      honours it from loopback, so each test has its own bucket.
    - **Fixtures,** seeded the way `smoke.sh` does:
      1. sign up the Owner by email code (read from the capture server) and run `lullaby grant-owner <email>`;
      2. `POST /web/session` for the console cookie;
      3. a step-up proof for each console write, through `POST /account/step-up/otp` and `POST /account/step-up`.

      With that session the fixtures create what management keys cannot (`site/content/docs/operations/management-api.mdx`): the
      pending terms (`POST /admin/consent-notices`) and the SSO organization (`POST /organizations`, then
      `POST /organizations/:org_id/sso/oidc` against the second Lullaby, with the draft submitted and approved). Plain
      accounts, accounts with an authenticator, locked accounts and accounts with a passkey are created through the
      sign-up routes and the account factor routes.
    - **Factors:** authenticator codes are computed from the enrolled secret. Passkeys use Chromium's virtual
      authenticator, so passkey specs are tagged and run in the Chromium projects only.
    - **Accessibility:** `axeViolations` moves from `web/scripts/shots.mjs` into `web/scripts/axe.mjs` (with a
      one-line `axe.d.mts` for the typecheck), and both `shots.mjs` and `web/e2e/axe.ts` import it. It runs `axe-core`
      with the WCAG 2.2 A and AA tags and fails on serious or critical violations that are not in
      `web/tests/visual/axe-known.json`.
    - **Settings:** English locale; traces, screenshots and video kept on failure.

#### 30. `web/e2e/flows/` (Create)
*   **Type / Scope:** the specs.
*   **Files:** `sign-in.spec.ts`, `sign-up.spec.ts`, `mfa.spec.ts`, `magic-link.spec.ts`, `sso.spec.ts`,
    `invitation.spec.ts`, `recovery.spec.ts`, `consent.spec.ts`, `device.spec.ts`, `authorize-params.spec.ts`,
    `edge-cases.spec.ts`.
*   **Proposed Changes:**
    - Happy paths and today's behaviour first, addressed by accessible names in English until `data-lx-step` exists.
    - Known bugs (magic-link MFA, magic-link terms) are `test.fail` with an issue link until Phase 3 fixes them. The
      `login_hint` `test.fail` clears when item 12 lands.

#### 31. `web/package.json`, `web/tsconfig.json`, `web/vitest.config.ts` (Modify)
*   **Type / Scope:** web tooling for the suite.
*   **Proposed Changes:**
    - `"e2e": "playwright test -c e2e/playwright.config.ts"` in `scripts`.
    - `tsconfig.json`'s `include` becomes `["src", "e2e"]`, and `@types/node` is added to `devDependencies` (it is
      present only transitively today).
    - `vitest.config.ts`'s `include` gains `src/flows/**/*.test.ts` (Phase 3 tests, item 35).

#### 32. `.github/workflows/ci.yml` (Modify); `.github/workflows/release.yml` (Modify)
*   **Type / Scope:** CI for the browser suite.
*   **Proposed Changes:**
    - A new job, `browser-pr`, runs with `if: github.event_name == 'pull_request'`, on Node 22, with 4 shards
      (`--shard=${{ matrix.shard }}/4`). Its steps: a Postgres service, `sudo apt-get install -y --no-install-recommends
      redis-server postgresql-client jq`, the Rust toolchain and cache, `cd web && npm ci`,
      `npx playwright install --with-deps chromium webkit`, then `E2E_MATRIX=pr npm run e2e`. It is a separate job
      because sharding the existing `e2e` job would run `scripts/e2e.sh` and `scripts/smoke.sh` four times.
    - A new job, `e2e-full`, runs with `if: github.event_name == 'push' && github.ref == 'refs/heads/main'`, installs
      all three browsers and runs `E2E_MATRIX=full npm run e2e`. Playwright retries once on `main` only, and its flaky
      report is posted to the run summary.
    - `e2e-full` must not be cancelled by a later push. The workflow-level `concurrency` setting changes from
      `cancel-in-progress: true` to `cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}`, so runs on `main` are
      never cancelled and branch and pull-request runs still are.
    - `release.yml` gains `permissions: actions: read` and a step before the image build that polls
      (`gh run list --workflow ci.yml --commit "$GITHUB_SHA"`, then `gh run view`) for the `e2e-full` result on the tag's
      commit, for up to 60 minutes. It fails the release when the result is not a success or when no run appears in
      time. 60 minutes is twice the 30-minute budget of the full matrix (§5.3).

#### 33. `.claude/skills/testing/SKILL.md`, `site/content/docs/contributing/development.mdx` (Modify)
*   **Type / Scope:** contributor docs.
*   **Proposed Changes:**
    - How to run the suite locally (`cd web && npm run e2e`, WebKit by default) and the full matrix
      (`cd web && E2E_MATRIX=full npm run e2e`, in CI or in the public Playwright Linux container).
    - The flaky-test rule: a person marks a flaky test `test.fixme` with an issue link, and a release requires that no
      CUJ spec is `fixme`.
    - The rule that a hosted-page change adds or updates a browser test.

### Phase 3: Flow definitions (order C)

#### 34. `web/src/flows/types.ts`, `web/src/flows/useFlow.ts` (Create)
*   **Type / Scope:** the flow types and the flow hook.
*   **Proposed Changes:**
    - **Types** (`types.ts`):

      ```ts
      type Outcome = 'ok' | 'requires_mfa' | 'enrollment_required' | 'password_change_required' | 'mfa_prompt' | ErrorCodeString
      type Ending =
        | { end: 'signed_in' }
        | { end: 'continue'; flow: string; step?: string }
        | { end: 'cancelled' }
        | { end: 'failed'; code: string }
        | { end: 'redirected' }
      type Next = { step: string } | Ending
      interface StepDefinition {
        id: string
        component: ComponentType<StepProps>
        call?: (ctx: FlowContext, input: unknown) => Promise<{ outcome: Outcome; data?: unknown }>
        on: Partial<Record<Outcome, Next>>   // an unmapped outcome uses the flow's default
        captcha?: boolean
        resumable: boolean
        lostState: { goTo: string; notice?: string }
        timers?: { resend?: number }
        exceptions?: Record<string, string>   // where this step differs from §1.5's defaults
      }
      interface FlowContext {
        oauth: OAuthParams
        identifier?: string
        tokens: { mfa?: string; signup?: string; password_change?: string; access?: string }
        client: string
      }
      type FlowEvent = { type: 'submit' | 'resend' | 'back' | 'cancel'; value?: unknown }
      type StepProps = { ctx: FlowContext; report: (event: FlowEvent) => void }
      ```

      `ErrorCodeString` is a code from `contracts/errors.json`. `captcha` is set on identify, password, email-code,
      sms-code, the sign-up email-code step and change-password, the steps `CAPTCHA_STEPS` covers today. There is no
      `terms_pending` outcome: the terms step is reached only from a refusal (the Appendix).
    - **`useFlow`:**
      - navigates with react-router `navigate(url, { state: { v: 1, flow, step } })`;
      - on `popstate`, restores a resumable step or applies `lostState` with `replace`;
      - retries a `captcha` step's call once on `captcha_required`, as `withCaptcha` does today;
      - runs timers from `retry_after`, reusing `startLockoutTimer`'s countdown behaviour;
      - maps errors through `describeError`;
      - moves focus to the new step's heading on every step change, Back and Forward included (§NFR);
      - ends with `location.replace`.
    - `completeLogin`, `finishOAuth` and `startLockoutTimer` (today inside `UniversalLogin.tsx`) move into
      `finishSignIn` and `useFlow`; they are reused, not rewritten.

#### 35. `web/src/flows/` definitions (Create); `web/src/flows/*.test.ts` (Create)
*   **Type / Scope:** the definitions and their vitest tests.
*   **Files:** `identify.ts`, `signIn.ts`, `signUp.ts`, `mfa.ts`, `magicLink.ts`, `ssoReturn.ts`, `invitation.ts`,
    `finishSignIn.ts`.
*   **Proposed Changes:**
    - The steps and transitions in the Appendix. `finishSignIn` is the after-token stage (§1.2). `mfa` is the
      before-token stage, entered by `continue` from any flow on `requires_mfa` or `enrollment_required`. `finishSignIn`
      calls `POST /authorize` and shows terms only when it is refused with `terms_required`; it makes no pre-check.
    - Tests: every outcome leads to a declared step or ending; no step is unreachable; `finishSignIn` never starts
      without a token. The first test asserts that it found the definition files, so a wrong glob in
      `vitest.config.ts` fails loudly.
    - The `call` fields name the server routes each flow uses; item 41 generates the route list from them.

#### 36. `web/src/pages/auth/steps/` (Create); `web/src/lib/i18n.test.ts` (Modify)
*   **Type / Scope:** one component per step.
*   **Proposed Changes:**
    - Today's step bodies move out of `UniversalLogin.tsx` unchanged in appearance, each taking `StepProps` (item 34),
      with vitest render tests.
    - `i18n.test.ts`'s `FILES` list gains the moved step components (`src/pages/auth/steps/*.tsx`, read with
      `readdirSync` as the `pages/auth` files are, which does not descend into subdirectories), so their `tr()` keys
      stay checked. `MagicLink.tsx` is already in the list and `SsoFinish.tsx` is covered by the `pages/auth` scan.

#### 37. `web/src/pages/UniversalLogin.tsx`, `web/src/pages/MagicLink.tsx`, `web/src/pages/auth/SsoFinish.tsx`, `web/src/pages/auth/SsoConfirm.tsx`, `web/src/pages/Invite.tsx` (Modify)
*   **Type / Scope:** pages.
*   **Proposed Changes:**
    - Each renders its flow through `useFlow` in `SignInFrame`. `UniversalLogin` starts at `identify`.
    - `MagicLink` drops its MFA refusal: on `requires_mfa` it continues into `mfa`. It removes the token from its URL
      after verification. In a browser without the parked request, it shows the "go back to the device where you
      started" notice. Its Phase 1 terms view (item 12) is replaced by `finish/terms`.
    - The lost-state notice is the existing `ul.too_long_sign_in_again`; no new key is added.

#### 38. `web/src/components/auth/SignInFrame.tsx` (Modify); `web/src/lib/pages.ts` (Create)
*   **Type / Scope:** the frame and the page ids.
*   **Proposed Changes:**
    - `SignInFrame` takes a `page` prop typed by `PAGE_IDS` and sets `data-lx-page` on the element that carries
      `data-lx-part="root"`, and `data-lx-step` (internal) on the element that carries `data-lx-part="card"`. The page
      id is on the root so that a selector such as `[data-lx-page="sign-in"] [data-lx-part="panel"]` can scope a part
      outside the card.
    - `pages.ts` holds `PAGE_IDS` and the component-to-page map of item 16. `pages.test.ts` (item 19) checks it against
      `contracts/css.txt`.

#### 39. Pages given a page id only (Modify)
*   **Files:** `EmailVerify.tsx`, `PasswordReset.tsx`, `PhonePasswordReset.tsx`, `PasswordResetComplete.tsx`,
    `RecoverAccount.tsx`, `RecoverCancel.tsx`, `SsoConfirm.tsx` (in `web/src/pages/auth/`); `DevicePage.tsx`,
    `AppHandoff.tsx`, `ConsentPage.tsx`, `OrgSetup.tsx` (in `web/src/pages/`).
*   **Type / Scope:** pages not yet on definitions.
*   **Proposed Changes:** each passes its `page` id to `SignInFrame`, per item 16's map, and nothing else. Their move
    onto definitions is Phase 5.

#### 40. `web/vite.config.ts` (Modify); `web/scripts/check-flow-size.mjs` (Create); `web/package.json` (Modify); `.github/workflows/ci.yml` (Modify)
*   **Type / Scope:** the bundle-size check (§NFR).
*   **Proposed Changes:**
    - `manualChunks` puts `src/flows/` in a chunk named `flows`.
    - `check-flow-size.mjs <dist-dir>` gzips the built `flows-*.js` chunk and fails above 8 KB. 8 KB is about the size
      of the step-handling code in today's `UniversalLogin` once its handlers move into definitions; the first Phase 3
      build records the real figure, and a limit change is a reviewed edit, not an automatic one.
    - `npm run check:size` builds to a temporary directory (`npx vite build --outDir /tmp/lullaby-dist --emptyOutDir`)
      and runs the script; the CI web job runs it after `npm run build`.

#### 41. `web/scripts/gen-flow-docs.mjs` (Create); `site/content/docs/reference/flows.mdx` (Generated); `docs/src/SUMMARY.md` (Modify)
*   **Type / Scope:** docs.
*   **Proposed Changes:**
    - One plain-text diagram per flow (boxes and arrows in a code block; the mdBook has no Mermaid preprocessor and
      this plan adds no tool), its exceptions table, the page ids, and which server routes each flow calls, generated
      from the definitions' `call` fields.
    - `--check` runs inside `check:contracts`.

#### 42. `web/e2e/flows/*.spec.ts` (Modify)
*   **Type / Scope:** tests.
*   **Proposed Changes:** address `data-lx-step` and `data-lx-page`, and remove the `test.fail` marks that Phase 3
    fixes (magic-link MFA and terms).

### Phase 4: Sign-in counters (order D)

#### 43. `crates/common/src/config.rs` (Modify); `config.toml` (Modify)
*   **Type / Scope:** configuration.
*   **Proposed Changes:** a `TelemetryConfig` struct, `[telemetry] sign_in_counters = true`, with
    `#[serde(default = "default_true")]` as the other defaulted settings use and the env override
    `TELEMETRY_SIGN_IN_COUNTERS` read with the existing `env_flag` helper (`TELEMETRY_SIGN_IN_COUNTERS` has no
    `LULLABY_` prefix, as `DEPLOYMENT_NAME` has none). `Config` gains `#[serde(default)] pub telemetry`. When the
    setting is false, the counters layer counts nothing. A config test checks the default, the file value and the
    env override.

#### 44. `crates/api/src/sign_in_counters.rs` (Create); `crates/api/src/routes.rs` (Modify); `crates/api/src/main.rs` (Modify)
*   **Type / Scope:** the request layer.
*   **Proposed Changes:**
    - `main.rs` gains `mod sign_in_counters;`. A layer on the router reads the matched route template and, for a route
      that `ClassedRoutes` recorded (`route_policy.rs`'s `Recorded`) in the sign-in and account groups, increments
      `lullaby_auth_requests_total{route,outcome,client}`. The route label comes from that record, so there is no third
      route table.
    - `outcome` is `ok` for a 2xx or 3xx answer, the `ErrorCode` the response extension holds (item 2), or `other` for
      a 4xx or 5xx answer without one.
    - On a route that issues tokens or a web session, a successful answer also increments
      `lullaby_sign_ins_total{route,client}`. These are `/login`, `/login/mfa`, `/login/phone`, `/login/passkey/finish`,
      `/login/mfa/passkey/finish`, `/login/ldap`, `/otp/verify`, `/phone/otp/verify`, `/email/otp/verify`,
      `/magic-link/verify`, `/social/token`, `/upstream/:provider/token`, `/register/email/complete` and
      `POST /web/session`, native routes included. The batch confirms the list against `routes.rs` and decides how
      `POST /token` counts: its authorization-code grant is a sign-in, a refresh is not.
    - `client` is the `client_id` for a client the operator registered (from `[[clients]]` or the console), `dynamic`
      for a client made by dynamic registration (its id starts with `dyn_`, as `dynamic_register_client` generates it),
      and `none` otherwise. Handlers that know their client attach it to the response through one helper, so the layer
      never reads a request body. The series are bounded by the declared routes, `ErrorCode::ALL` plus two values, and
      the operator's own clients.
    - The counters follow the `SSO_START_CAPPED` pattern in `handlers/metrics.rs`: a process-wide static behind a
      `Mutex<BTreeMap<…>>`, with a poisoned lock read through `into_inner`.
    - Tests: a refused sign-in counts under its code; a native route counts under `none` or its client; a `dyn_` client
      counts as `dynamic`; the setting off counts nothing.

#### 45. `crates/api/src/handlers/metrics.rs` (Modify)
*   **Type / Scope:** metrics output.
*   **Proposed Changes:** render the two counters in the existing hand-written format, beside
    `render_sso_start_capped`, with `# HELP` and `# TYPE` lines.

#### 46. `site/content/docs/operations/telemetry.mdx` (Create); `docs/src/SUMMARY.md` (Modify)
*   **Type / Scope:** operator docs.
*   **Proposed Changes:** what is counted and the labels (§6.1), what it may contain (§6.2), the `[telemetry]
    sign_in_counters` setting, and a paragraph operators can adapt for a privacy notice. The `the_summary_lists_every_page`
    test in `docs_tests.rs` checks the `SUMMARY.md` entry.

### Phase 5: Remaining flows, the 1.0 hardening lists and the promise (order E)

#### 47. `web/src/flows/` (Create): `recovery.ts`, `consent.ts`, `device.ts`, `orgSetup.ts`; their pages (Modify)
*   **Type / Scope:** flows.
*   **Proposed Changes:** move recovery, consent (after design-system Phase 4 brings it into React), device and
    organization setup onto definitions, with browser tests. `finish/consent` reuses `followOAuthResult` and
    `holdConsentToken` from `web/src/lib/oauth.ts`.

#### 48. `contracts/` lists for the 1.0 hardening (Create); `crates/api/src/contracts_tests.rs` (Modify)
*   **Type / Scope:** the before-1.0 rows of §4.1, each added once a typed source exists.
*   **Proposed Changes:**
    - **Webhook payload schemas** (`contracts/webhooks/<event>.v1.json`), once each event has a payload struct. The
      payload is one `json!` blob today.
    - **Config keys and environment variables** (`config.txt`), once `config.rs` can list its keys.
    - **Headers** (`headers.txt`), once the `X-Lullaby-*` names are constants.
    - **OIDC claims, scopes and discovery fields** (`oidc.txt`).
    - Each list uses the same check as Phase 1 and gets a section in `compatibility.md` (item 49).

#### 49. `site/content/docs/reference/compatibility.mdx` (Create); `docs/src/SUMMARY.md` (Modify); `crates/api/src/docs_tests.rs` (Modify)
*   **Type / Scope:** docs.
*   **Proposed Changes:**
    - §7.1's table, the public surfaces (one section per `contracts/` file), the lifecycle and warning table, the
      behaviour-switch rule and the pre-1.0 rule.
    - A test fails if a `contracts/` file has no section.

#### 50. `site/content/docs/getting-started/upgrading.mdx` (Modify)
*   **Type / Scope:** docs.
*   **Proposed Changes:** one section per major, starting with 1.0: removals, behaviours that change default, and how to
    check a deployment.

#### 51. `AGENTS.md`, `.claude/skills/repo-workflow/SKILL.md` (Modify)
*   **Type / Scope:** contributor rules.
*   **Proposed Changes:**
    - Public names go through `contracts/`, and removals through `deprecations.toml`.
    - A flow change updates its definition and adds a browser test.
    - From 1.0, behaviour changes ship behind a behaviour switch.

#### 52. `CHANGELOG.md`, `ROADMAP.md` (Modify)
*   **Type / Scope:** release notes and plan.
*   **Proposed Changes:**
    - The changelog keeps Breaking, Behaviour and Deprecated sections.
    - The roadmap makes the compatibility promise the 1.0 gate.

### Verification Plan

*   **Compilation/Build:**
    - `cargo build --workspace --all-targets`;
    - `cd web && npx vite build --outDir /tmp/lullaby-dist --emptyOutDir` (a temporary directory, so the tracked
      `static/` is untouched, per the auth-ui skill);
    - `cd packages/auth-client && npm run build`, which also runs the export check of item 24;
    - `mdbook build docs`;
    - `docker build .` with `RUN_CHECKS` on.
*   **Unit Tests:**
    - `LULLABY_TEST_DATABASE_URL=postgres://localhost/lullaby_test_lullaby LULLABY_REQUIRE_DB=1 cargo test --workspace -- --test-threads=4`
      (the `AGENTS.md` line; the database name starts with `lullaby_test_`);
    - `cd web && npm test`;
    - `cd packages/auth-client && npm test`.
*   **Static Analysis & Linting:**
    - `cargo fmt --all --check`;
    - `cargo clippy --workspace --all-targets -- -D warnings`;
    - `cargo clippy -p lullaby-api --all-targets --features openfga -- -D warnings`;
    - `cd web && npm run typecheck && npm run check:design && npm run check:contracts && npm run check:size`;
    - for each of the three OpenAPI documents, `oasdiff breaking base.json head.json --fail-on ERR --err-ignore
      target/oasdiff-ignore.txt`, with `base.json` from `git show origin/main:<path>`.
*   **Contract checks:**
    - Renaming the page id `sign-in` in `PAGES` on a scratch branch fails with "add it (`UPDATE_CONTRACTS=1`)" for the
      new name and a removal failure naming `contracts/css.txt` and `sign-in` (CUJ 4).
    - A scratch `deprecations.toml` entry with a `deprecated_on` less than 90 days old refuses the removal once the
      workspace version is 1.0 or later; before 1.0 the same entry allows removal in the next minor.
    - `cargo test -p lullaby-api openapi` passes after `UPDATE_OPENAPI=1` and fails without it on a changed route.
*   **E2E/Integration:**
    - `scripts/smoke.sh` (with `LULLABY_SMOKE_DATABASE_URL=postgres://localhost/lullaby_test_smoke`) and `scripts/e2e.sh`;
    - the browser suite: `cd web && E2E_MATRIX=pr npm run e2e` on pull requests and `E2E_MATRIX=full npm run e2e` on
      `main`. All six projects pass, and no CUJ spec is `fixme`, before a release.
*   **On the operator's development deployment** (Borrro: `id-dev.borrro.com`):
    - walk CUJs 1–5 and 7 by hand once (CUJ 6 comes from the CI run of the full matrix);
    - sign in from Borrro's app, which maps codes and no longer matches English;
    - read `lullaby_auth_requests_total` and `lullaby_sign_ins_total` from `/metrics`.
*   **Success measures after release:**
    - In the six months after release, no bug report on the hosted pages is traced to two pages finishing a sign-in
      differently.
    - Every name removed from a `contracts/` list has a `deprecations.toml` entry.
    - For each app, `/metrics` shows its sign-in routes' outcomes, native routes included.

--------------------------------------------------------------------------------

## Appendix: Flows and steps (Phase 3)

Step ids are internal (`data-lx-step`). Page ids are public (`data-lx-page`). "Lost state" is where a step that is not
resumable goes after a refresh, with the existing notice `ul.too_long_sign_in_again` ("That took too long. Sign in
again."). Only `identify/identifier` and the waiting steps survive a refresh (§1.3). Outcomes are written as `outcome`
for a 2xx answer and as the error code for a refusal. There is no `sign-in/method` screen: `identify/identifier`
routes from `/identify`'s answer.

| Flow (page) | Step | Server call | Outcomes → next | Resumable | Lost state |
|---|---|---|---|---|---|
| identify (`sign-in`) | `identify/identifier` | `POST /identify` | `ok` + known account → the method the answer allows: `sign-in/password`, `sign-in/email-code`, `sign-in/sms-code`, `sign-in/passkey`, `sign-in/ldap` or `sign-in/magic-link-sent`; `ok` with `status: "sso"` → `sign-in/sso-choice` (or `redirected` when SSO is the only method); `ok` + unknown account and sign-up allowed → `continue(sign-up, email-code)`; `sso_required` → `redirected` | yes | none |
| sign-in (`sign-in`) | `sign-in/password` | `POST /login` | `ok` → `signed_in`; `requires_mfa` or `enrollment_required` → `continue(mfa)`; `password_change_required` → `sign-in/change-password`; `mfa_prompt` (the answer carries tokens and asks the client to offer enrolment) → `signed_in`; `account_locked` → stay, with the countdown | no (the password is not kept) | `identify/identifier` |
| | `sign-in/phone-password` | `POST /login/phone` | as `sign-in/password`, with `rate_limited` → stay, with the countdown | no | `identify/identifier` |
| | `sign-in/email-code` | `POST /email/otp/send`, `POST /email/otp/verify` | `ok` → `signed_in`; `requires_mfa` → `continue(mfa)`; `invalid_code` → stay; `code_expired` → offer a new code | no (the address and code request are not kept) | `identify/identifier` |
| | `sign-in/sms-code` | `POST /otp/send`, `POST /phone/otp/verify` | as `sign-in/email-code` | no (the `request_id` is not kept) | `identify/identifier` |
| | `sign-in/passkey` | `POST /login/passkey/start`, `POST /login/passkey/finish` | `ok` → `signed_in`; the person cancels → `identify/identifier` | no | `identify/identifier` |
| | `sign-in/ldap` | `POST /login/ldap` | `ok` → `signed_in`; `requires_mfa` → `continue(mfa)` | no | `identify/identifier` |
| | `sign-in/sso-choice` | `POST /sso/:org_slug/start` | → `redirected` (the organization's SSO), or back to another method the answer allows | no | `identify/identifier` |
| | `sign-in/sso-organization` | `POST /sso/:org_slug/start` | → `redirected`. Today's `sso` step, where the person types an organization's identifier | no | `identify/identifier` |
| | `sign-in/change-password` | `POST /login/password-change` | `ok` → `sign-in/password`; `password_change_expired` → lost state | no | `identify/identifier` |
| | `sign-in/magic-link-sent` | `POST /magic-link/send` | waiting; resend | yes | none |
| sign-up (`sign-up`) | `sign-up/email-code` | `POST /register/email/start`, `POST /register/email/verify`; or, for a client with passwordless sign-up, `POST /email/otp/send`, `POST /email/otp/verify` | `ok` → `sign-up/name` or `sign-up/password` per client; for passwordless sign-up, `ok` → `signed_in` (or `continue(mfa)` on `requires_mfa`) | no | `identify/identifier` |
| | `sign-up/password` | `POST /register/email/password` | `ok` → `sign-up/name`. Today's `register` step | no | `identify/identifier` |
| | `sign-up/name` | `POST /register/email/complete` | `ok` → `signed_in`; `requires_mfa` or `enrollment_required` → `continue(mfa)` | no | `identify/identifier` |
| mfa (`mfa`) | `mfa/challenge` | `POST /login/mfa` (authenticator code), `POST /login/mfa/passkey/start`, `POST /login/mfa/passkey/finish` | `ok` → `signed_in`; `invalid_code` → stay; `mfa_expired` → lost state | no | `identify/identifier` |
| | `mfa/backup-code` | `POST /login/mfa` (backup code) | as `mfa/challenge` | no | `identify/identifier` |
| | `mfa/enroll` | `POST /2fa/totp/setup`, `POST /2fa/totp/enable`, `POST /2fa/passkey/register/start`, `POST /2fa/passkey/register/finish` (all with the `mfa_token`) | `ok` → `signed_in`; an SSO organization's enrolment → `redirected` | no | `identify/identifier` |
| magic-link (`magic-link`) | `magic-link/verify` | `POST /magic-link/verify` | `ok` + the parked request → `signed_in`; `ok` without it → the other-device notice (CUJ 5); `requires_mfa` → `continue(mfa)`; `invalid_or_expired_link` → `failed` | no (the token leaves the URL) | the other-device notice |
| sso-return (`sign-in`) | `sso-return/finish` | `POST /sso/handoff` | `ok` → `signed_in`; `requires_mfa` → `continue(mfa)` | no | `identify/identifier` |
| invitation (`invitation`) | `invitation/accept` | none until the person signs in; then `POST /organizations/invitations/:token/accept` | the page parks the token and sends the person to sign in; after `signed_in` it accepts the invitation and lands on `/account/organizations` | yes (waiting; the token is in the URL) | none |
| finish (the page of the calling flow) | `finish/passkey-nudge` | `POST /2fa/passkey/register/start`, `POST /2fa/passkey/register/finish` (optional) | done or skipped → next | no (the token is in memory) | `identify/identifier` |
| | `finish/terms` | `GET /account/legal/pending` (reads the notice), `POST /account/consents` | reached only from a `terms_required` refusal of `POST /authorize` or `POST /authorize/consent`; `ok` → next | no | `identify/identifier` |
| | `finish/consent` | `POST /authorize/consent` | allow or deny → the return | no | `identify/identifier` |
| | `finish/return` | `POST /authorize` or `POST /web/session` | `ok` → `location.replace` | none | none |

Recovery, consent (as its own flow), device and organization setup are mapped in Phase 5 (`web/src/flows/`: `recovery`,
`consent`, `device`, `org-setup`; `site/content/docs/reference/flows.mdx` lists their steps). The unused
`POST /register/email/resume` (which resumes a sign-up from a `signup_token`) is not used for refresh, for the same
reason as Alternative J: it would keep a token the pages deliberately keep out of storage.

--------------------------------------------------------------------------------

*Drafted with EGM*
