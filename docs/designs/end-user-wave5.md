# The end-user experience: sign-in across apps, passkey prompt, languages, sign-up rules, templates, branding, account pages (Wave 5)

*   **Author:** Claude Code (EGM `egm-draft`), for the Treato founders
*   **Status:** Draft, revision 2. Revision 1 (`b208a89`) had a fresh-context code-accuracy review
    (3 Blockers, 21 Majors, 18 nits); every finding was checked against the code and the outcome of
    each is in "Review resolution" at the end. Revision 2 also applies the founder decision of
    30 Oct 2026 that removes Google and Apple sign-in (Item 1 is cut). Not yet reviewed a second time.
    The founder pre-approved drafting the whole document in one pass (no section gates), so the
    engineering decisions below carry their reasons and only product choices are open questions.
*   **Date:** 2026-10-30
*   **Scope:** `docs/PARITY_PLAN.md` "Wave 5: the end-user experience", items 2 and 4 to 9.
    Item 3 (SMS one-time code as a second factor) is off by founder decision (29 Oct 2026) and is not
    designed here. Item 1 (Google and Apple sign-in, linked-accounts page) is cut by founder decision
    (30 Oct 2026); "Item 1" below records only the server-side rule that switches it off.
*   **Evidence level:** source read on local `main` at `002aa9c` (30 Oct 2026), and the review's
    findings re-checked against the working tree on 30 Oct 2026 (revision 2). Another agent is
    editing this checkout (the working tree has unstaged changes to `sso*.rs`, `org_sign_in.rs`,
    `mod.rs`, `routes.rs`, `route_policy.rs` and more, and migrations already reach 075), so every line
    hint is a starting point and each commit re-greps it. The hosted
    sign-in was read after its redesign (`2afc484`, `9a5619e`). Vendor claims come from the Clerk,
    WorkOS, OpenID Foundation and Chrome pages named under "Additional Resources", read on 30 Oct 2026
    through a fetch tool that summarises pages; a claim marked "not found" means the summary of the
    page did not say, not that the vendor lacks the feature. India claims (DLT, DPDP) come from
    secondary sources and `docs/compliance/obligations.md`, and are marked as such. Nothing was built
    or run. Source is not deployment proof.
*   **Entry criteria:**
    *   Migration numbers below are `<n1>` to `<n7>`, assigned at commit time above the highest on
        local and on `origin/main` (`repo-workflow` skill, step 2). Local `main` has 075 today;
        SSO phase B, Wave 4 and Wave 6 plan more. None of the tables or columns named here exists.
    *   The hosted sign-in frame (`web/src/components/auth/SignInFrame.tsx`) is the founder-approved
        look (28 Oct 2026). Everything new on a hosted page sits inside it and follows
        `.claude/skills/auth-ui/SKILL.md`. Nothing here changes the frame.
    *   Nothing is pushed or deployed (`docs/PARITY_PLAN.md`, "How it runs"). The live check of each
        screen happens in the T3 preview pane against a local Treato ID on a `treato_test_*` database.

--------------------------------------------------------------------------------

## Terms

*   **Hosted sign-in:** the Treato ID web pages that sign a person in for an app
    (`/universal-login`, consent, device, recovery and status pages), inside `SignInFrame`.
*   **Browser session (console cookie):** the `__Host-treato_session` cookie and its `sessions` row
    (`web_session.rs`, `docs/designs/console-access.md`). `SameSite=Strict`. Only the hosted sign-in
    without an app (`client_id` none) creates it. It carries console power.
*   **OIDC session (new):** a Treato ID login that lives in the browser and lets a second app get an
    authorization code without asking again. Cookie `__Host-treato_oidc`, table `oidc_sessions`.
    It is not the browser session and carries no console power. The word "SSO" in this repository
    already means an organization's own identity provider (`sso_org_id`, `sso_handoffs`); this design
    says "OIDC session" for the browser login and never "SSO session".
*   **Bound session:** a session signed in through a hospital's identity provider
    (`sessions.sso_org_id`). `route_policy.rs` refuses it by default on every protected route.
*   **Handoff:** a one-time secret in a URL fragment that a finished hospital-SSO redirect leaves for the
    hosted page to spend (`sso_handoffs`, `docs/designs/enterprise-sso-scim.md` §A.1). This wave
    adds none.
*   **Slot:** one editable piece of an email template: subject, heading, introduction, closing line.
    The layout, the code, the link and the security line are not slots.
*   **DLT:** TRAI's Distributed Ledger Technology rules for SMS in India. A sender registers a header
    and each message text (a template with `{#var#}` placeholders); an unmatched message is blocked.
*   **Locale:** a BCP 47 language tag from the list this design enables (`en`, `hi`, `te`, `ta`,
    `bn`, and `kn` if the founder agrees, Q2).

## Overview

Wave 5 makes the hosted sign-in and the account pages complete for the person using them, which is
what Clerk's `<SignIn />`, `<SignUp />` and `<UserProfile />` components and WorkOS AuthKit give
their customers. Treato ID has most server routes already (consents and
rights requests, phone attach, domain verification) and almost no screen that reaches them, and it
lacks six things outright: a browser login that a second app can reuse, a way out of that login
(`end_session`), language support, sign-up rules, editable messages, and branding that the hosted page
reads. Seven items (Google and Apple sign-in was an eighth and is cut), one design, built in the order of "Build order".

## The Problem

Each item is a gap found in source on `002aa9c`.

1.  *(Cut, founder decision 30 Oct 2026: Google and Apple sign-in is removed everywhere. See Item 1
    for the server-side rule and what replaces it.)*
2.  **Every app asks again, and there is no sign-out.** `GET /authorize` takes
    `user_id: Option<Extension<Uuid>>`, but no middleware sits on that route, so the value is always
    `None` and a signed-in person is always sent to the login page (`authorize.rs:50-70, 194-253`). The
    redirect to `/universal-login` drops `prompt`, `login_hint`, `acr_values` and `max_age`; the page's
    own parser reads `login_hint` and `prompt` (`web/src/lib/oauth.ts:20-34`) but never receives them.
    `prompt=consent` is the only value the server reads, and `AuthorizeRequest` has no `login_hint`, `max_age` or `ui_locales` field at all. Discovery has no `end_session_endpoint`;
    `oauth_clients` has no post-logout redirect list; the ID token has no `sid`
    (`crates/common/src/oidc.rs`, `IdTokenClaims`). The only sign-outs are the app's own refresh-token
    revokes (`/logout`, `/token/revoke`, `/oauth/revoke`) and `DELETE /web/session` (the console
    cookie only). `state` is appended to redirects without encoding in four places:
    `authorize_with_token` (twice, `authorize.rs:486, 539`: this is `POST /authorize`, the path every
    hosted sign-in ends in), `build_redirect` (`:920`) and `redirect_error` (`:983`).
3.  *(Off: SMS second factor.)*
4.  **The passkey dialog is a surprise.** After every sign-in of an account with no passkey,
    `completeLogin` calls `silentPasskeyEnrollment` (`UniversalLogin.tsx:253`, `webauthn.ts:152-212`).
    After an OTP sign-in that opens the device's biometric dialog with no explanation, every time,
    until the person creates one (Chrome's own note: a silent create needs a password autofill, so it
    cannot upgrade a code sign-in). `GET /passkey/promote` exists but only says "has none"; the "at
    most 3 prompts" is a comment that says the client counts, and the client does not.
5.  **English only, and +91 only.** `web/` has no translation layer (no `i18n`, `locale` or `lang`
    code outside `consent_notices.language`); strings are literals in components, and server error
    bodies are English sentences shown as sent (`web/src/lib/errors.ts`, `SERVER_TEXT`). The hosted
    page prepends `+91` to ten-digit input (`UniversalLogin.tsx:312-340`). The server already accepts
    any 10 to 15 digit number (`otp.rs:491-504`; five more validators copy the idea, F7), and Message
    Central's splitter assumes the last ten digits are the national number
    (`message_central.rs:371-381`), which is wrong for a UAE (9 digits) or Singapore (8 digits) number.
    A Singapore number `+65 8123 4567` has ten digits in all, so the splitter is not even reached
    by its `> 10` branch and sends it as an Indian number (`countryCode=91`). `users` has no `locale` column.
6.  **Anyone can create an account.** `sign_up` settings hold identifiers, password and verification
    only (`SignUpSettings`). Accounts are created at eleven places (the list in Item 6; the social site left with Item 1),
    each with its own checks. There is no per-app mode, no allow or block list, no disposable-address check
    (`identity-authorization-program.md` W9.4, parked, now in scope).
7.  **Messages are code.** `EmailTemplate` is an enum with `render_html`, `render_text` and `subject`
    in Rust (`crates/common/src/email.rs:58-700`); changing a word is a deploy, and every message is
    English. The OTP SMS text is not Treato's at all: `message_central.rs:170-215` sends only the
    number, length and expiry, and Message Central chooses the text from the template registered in
    its own dashboard. Nothing in this repository composes an SMS.
8.  **Branding exists in the database and nowhere on the page.** `oauth_clients` has `logo_url`,
    `primary_color`, `background_color`, `accent_color`, `custom_css_url`, `favicon_url`,
    `login_message` (`logo_url` is from migration 001, the rest from 002), served unvalidated by the public
    `GET /clients/:id/branding` (`branding.rs`). The hosted page reads only `name`; the console form
    edits only the logo URL (`Applications.tsx:22-53`). `organizations.branding` (migration 026) is a
    JSON column that no sign-in page reads; child-organization creation writes it and the organization
    responses return it (`organizations.rs:503-545`), so existing values such as `{"color": ...}` must
    survive. `custom_css_url` is a standing risk: a field that would load an
    arbitrary stylesheet onto the page where people type codes.
9.  **Account pages stop short.** `users.avatar_url` and the `picture` claim exist
    (`userinfo.rs:41-49`), with no way to set a picture. `/phone/attach/send` and `/verify` exist and
    work (`phone_attach.rs`) with no page; the old `POST /credentials` UI control was removed in Wave 1 (the route remains,
    `routes.rs:375`).
    `PUT /2fa/passkeys/:id` does not exist (the list and the delete do, `routes.rs:275-276`; the table
    has a `name`, migration 024). The organization page has Members, Invitations, Auto-join, Security,
    Settings, Audit and Children tabs (`OrganizationSettings.tsx:20, 199-209`) and no Domains tab,
    although `list_domains`, `add_domain` and `verify_domain` exist (`routes.rs:442-447`) and
    there is no route to remove a domain. `/account/consents`, `/account/legal/pending` and
    `/account/rights-requests` (`routes.rs:834-860`) have no page, so the DPDP rights Treato ID
    already implements are invisible to the person who holds them.

## Goals

*   **G1.** *(Cut, 30 Oct 2026: social sign-in.)* Social sign-in is switched off on the server and the
    people who used it sign in by e-mail code (Item 1).
*   **G2.** A second first-party app that opts in gets an authorization code from `/authorize` with no
    login page when the person has a live OIDC session. `prompt`, `login_hint`, `max_age`,
    `acr_values` and `ui_locales` are read and act as OpenID Connect Core says. An `end_session`
    endpoint ends the OIDC session and the app sessions it produced.
*   **G3.** The OIDC session cannot become console power, never serves a bound session, never serves
    Treato Health, and is never read by any route except the exact list in Item 2 (each route and its
    alias), which a router-walk test pins.
*   **G4.** The passkey offer is a screen that says what a passkey is and has "Not now" and "Don't ask
    again", at most three times per account.
*   **G5.** The hosted page and the emails it triggers work in Hindi, Telugu, Tamil and Bengali (and
    Kannada if Q2 says so), in English by default, with a country picker that offers only the
    countries the founder enabled (India alone to begin with).
*   **G6.** A platform admin can set, per app, whether sign-up is open or restricted, add allow and
    block entries, and block disposable addresses. Every place that creates an account must hold an
    `Admitted` proof from one function to store it, and a test fails when a new creation site does not.
*   **G7.** A platform admin can edit the wording slots of the email templates, in each language, with
    a preview; the SMS templates are listed with their DLT registration and a preview.
*   **G8.** An app and an organization can have a logo and an accent colour that the hosted page shows,
    with a preview of the hosted page in the console. No custom CSS.
*   **G9.** A person can set an avatar, add and verify a phone, rename a passkey, and see and use
    their DPDP consents and rights requests; an organization admin has a Domains tab and can edit the
    organization's profile and branding.
*   **G10.** Treato Health's sign-in does not change.

## Non-Goals

*   **SMS second factor and any new SMS feature** (founder, 29 Oct). The SMS item here is a read-only
    catalogue and preview (Q5).
*   **Joining the Treato ID account pages to the OIDC session.** Opening `/account/*` after signing in
    to an app still asks once. Console power must keep requiring a proven second factor, and
    converting an OIDC session into a console cookie is the hole that finding 2 of
    `docs/PARITY_PLAN.md` "Wave 2 repair" closed. A later, separately reviewed step (Future
    Improvements).
*   **Back-channel and front-channel logout** (OpenID Connect Back-Channel Logout 1.0). `end_session`
    revokes Treato ID's sessions; other apps learn at their next refresh (at most the access-token
    lifetime, 15 minutes).
*   **Third-party consent after an OIDC session.** The consent route needs a bearer token or the
    console cookie. A third-party client with no covering consent falls back to the login page.
*   **Several accounts at once** (Clerk multi-session; P2 in `docs/PARITY_PLAN.md`: skip).
*   **Custom domains per app or clinic** (P4: after Wave 5), **custom CSS**, **SVG logos**, **fonts**,
    **per-app email templates**, **waitlist mode**, **email subaddress blocking as a separate switch**
    (block entries already catch `+tag` forms), **any social sign-in button** (Google, Apple and the
    rest are cut by founder decision, 30 Oct 2026; generic upstream OIDC providers and hospital SSO are
    a separate feature and stay).
*   **A new SMS provider or any change to what Message Central sends.**
*   **App adoption.** The apps turning on the OIDC session, `end_session` and the language parameter is
    W7 (`@treato/auth-client`). This wave ships the server and the hosted pages.
*   **Translating server error text for routes outside the hosted sign-in.**
*   **New SMS features** (founder, 29 Oct): no SMS second factor, no SMS invites. Phone-code sign-in
    stays as it is.
*   **Right-to-left languages** (Urdu). The catalog format and `dir` handling do not block them; none
    is enabled.
*   **Feature flags.** None for new behaviour, with the exceptions named: the OIDC session is opt-in per
    client (a security property of each app, as the existing client settings are), a locale is enabled by
    a list, a country by the sign-in experience, a template by an override row. Every new route is new;
    every changed behaviour is either opt-in or a new refusal code, and the endpoints the ten apps call
    keep today's response shapes (D10).

## Open Questions

Only product choices are here. Engineering choices are in "Decisions" with their reasons.

*   **Q1. Which apps get the OIDC session, and for how long?** It is off for every client until
    switched on in the console. **Recommendation:** on for `treato-website`, `treato-clinic` and
    `treato-clinic-desktop` on DEV first, then production; off for `treato-health`, every `*-mobile`
    client and `treato-watch`; lifetime 8 hours idle, 24 hours absolute, as a browser-session cookie
    (gone when the browser closes), settable in the sign-in experience between 15 minutes and 24 hours
    idle and 1 and 168 hours absolute. Front-desk computers are shared; a receptionist who leaves a
    desk should not leave a doctor's session open for a week, and 8 hours is one shift. Apps that
    show patient records can ask for `max_age=3600` to force a recent sign-in.
*   **Q2. Which languages, and who checks the translations?** The plan says Hindi, Tamil, Telugu and
    Bengali at least. The launch cities are Hyderabad and Bengaluru (`treato-launch-cities`), where
    Telugu and Kannada are the local languages and Kannada is not on the list.
    **Recommendation:** build for `en`, `hi`, `te`, `ta`, `bn` and `kn`; enable a locale in production
    only after a native speaker the founder names has read its security and sign-in strings (the
    catalog has a `reviewed_by` field per locale, and the enabled list is in code, not in the
    console). Enable `hi` and `te` first (Hyderabad), then `kn` (Bengaluru), then `ta` and `bn`. Machine
    drafts are a starting point; a wrong word in "your code expires in" or in a recovery message is a
    support call and, for a consent notice, a legal problem.
*   **Q3. Which countries may sign in by phone?** The server today accepts any number. A picker that
    lists 240 countries also invites SMS fraud (a premium-rate or pumping attack costs money per
    send). **Recommendation:** India only at launch, so the picker shows a fixed `+91`; the setting
    `phone_countries` takes a list, and the founder adds the family-abroad corridor (UAE, US, UK,
    Singapore, Canada, Australia) when an overseas relative needs to manage a parent's account. Each
    country added needs its own send cap (default 3 a day per number, 200 a day per country) and the
    national-number length rule from the commit LG3, which fixes `message_central.rs`.
*   **Q4. Which apps are invite-only or restricted at launch, and is disposable-email blocking on?**
    **Recommendation:** every app `open` and disposable blocking off, except `treato-admin` and
    `treato-ads`, which are staff and advertiser apps with no public sign-up (their client config sets
    `showRegister: false`): set them `restricted` so a stranger cannot create an account that then
    holds a Treato ID. Turn disposable blocking on for `treato-ads` only. Health stays `open` with the
    check off, so its sign-up does not change.
*   **Q5. SMS templates: read-only catalogue now?** Treato cannot edit SMS wording, because Message
    Central holds the text (see Item 7). **Recommendation:** ship the read-only catalogue and preview
    only; the founder supplies the DLT template ids and registered texts (a founder action, as P3
    says). An editable SMS template comes with the first Treato-composed SMS, which is off by the 29
    Oct decision. Clerk does not offer SMS wording edits either (its docs say to turn off Clerk's
    delivery and send the SMS yourself).
*   **Q6. Who may set an organization's logo and colour?** A hospital's logo on a Treato ID page is
    trust Treato lends to the hospital. **Recommendation:** an owner or admin of the organization sets
    it themselves, with a step-up proof, no pre-approval; the page always shows the organization's name
    from its record (not from branding) and "Treato ID" beside the logo; a platform admin can clear it.
    Pre-approval would put the founders in the loop of every hospital and does not stop a hospital
    from uploading another hospital's logo, which the review would have to catch by eye.

## Critical User Journeys (CUJs)

### CUJ 1: A person who used Google signs in by e-mail code (replaces the cut social CUJ)

*   **Given**: A production account with a `social_accounts` row for Google and a verified e-mail
    address. The website no longer shows a Google button.
*   **When**: They open the website's sign-in and enter their address.
*   **Then**: The hosted page sends an e-mail code, as it does for every account, and the sign-in
    finishes like any other (second factor if the account owes one, terms if required). Nothing
    consults the `social_accounts` row. A stale app build that still calls a `/social/*` route gets
    `410 social_sign_in_removed` (Item 1).

### CUJ 2: The second app does not ask

*   **Given**: The person signed in to `treato-website` through the hosted page; both apps have the
    OIDC session on.
*   **When**: They open the clinic web app, which redirects to `/authorize` with `prompt` absent.
*   **Then**: The browser is redirected straight back to the clinic app with a code. No login page.
    The clinic app's ID token has the `auth_time` and `amr` of the website sign-in.
*   **And when** the clinic app sends `prompt=login`, or `max_age=600` after ten minutes, or
    `login_hint` of another person: the login page is shown, and a successful sign-in replaces the OIDC
    session.
*   **And when** it sends `prompt=none` with no live OIDC session: the browser returns to the app with
    `error=login_required` and no page is shown.

### CUJ 3: Signing out of everything on this browser

*   **Given**: The person is signed in to two apps through one OIDC session.
*   **When**: One app redirects them to `end_session` with the ID token it holds and a registered
    post-logout address.
*   **Then**: The OIDC session ends, both apps' refresh tokens stop working, the cookie is cleared, and
    the browser returns to the registered address with the app's `state`. A request with no ID token
    shows "Sign out of Treato ID on this browser?" and ends nothing until the person presses the button.

### CUJ 4: A passkey offer that explains itself

*   **Given**: A signed-in account with no passkey, on a device that has a platform authenticator.
*   **When**: They finish an OTP sign-in.
*   **Then**: Before the app redirect they see "Sign in faster next time" with two sentences on what a
    passkey is, "Create a passkey", "Not now", "Don't ask again". "Not now" continues at once. They are
    not asked again for 14 days, and never more than three times.

### CUJ 5: A person who reads Telugu

*   **Given**: The browser's language is `te-IN`, or the app sent `ui_locales=te`.
*   **When**: They open the sign-in.
*   **Then**: Every label, button, error and the e-mail with their code is in Telugu. A switcher in the
    card's footer changes it. The country chip shows `+91`.

### CUJ 6: A closed app

*   **Given**: `treato-admin` is `restricted`; a stranger's phone is not on the allow list and has no
    invitation.
*   **When**: They enter it on the sign-in page.
*   **Then**: The page said, before they typed, that sign-in to this app is by invitation. They are told
    a code was sent whatever the number is; none arrives; verifying says the code is not valid. No
    account is created. An invited colleague, or an account that already exists, signs in as usual.

### CUJ 7: The founder rewrites a message and checks it

*   **Given**: A platform owner in the console.
*   **When**: They open "Messages", pick the e-mail-code template in Hindi, change the heading, and press
    Preview.
*   **Then**: They see the real e-mail in a sandboxed frame with sample values, can save (step-up), and
    can revert to the shipped text. The SMS tab lists the code SMS, its DLT template id and registered
    text, read-only.

### CUJ 8: An organization owner sets a logo

*   **Given**: The owner of a hospital organization.
*   **When**: They upload a logo and an accent colour on the organization's Settings tab and see the
    preview of the hosted page.
*   **Then**: A colour whose button text fails 4.5:1 contrast is refused with the ratio. After saving,
    the hospital's SSO sign-in and invitation pages show the logo beside "Treato ID" and the
    organization's name.

### CUJ 9: A person looks after their own privacy

*   **Given**: A signed-in person.
*   **When**: They open Privacy in their account.
*   **Then**: They see each consent with its notice version and language, can withdraw one, and can
    file a rights request (access runs the export at once; erasure points to the deletion flow) and see
    its due date.

## Technical Plan (Architecture)

### Decisions

| # | Decision | Reason |
|---|---|---|
| D1 | The OIDC session is its own cookie and its own table. It is never the console cookie and never a `sessions` row with `browser_secret_hash`. | The console cookie is `SameSite=Strict` and carries console power; `POST /web/session` converts only hosted sign-ins (`is_hosted_sign_in_client`) because converting any app's session was a P0 hole. `/authorize` is reached by a top-level cross-site `GET` from an app, which a `Strict` cookie does not accompany. Two cookies with different jobs cannot be confused by a route that reads one. |
| D2 | Cookie `__Host-treato_oidc`: `HttpOnly; Secure; Path=/; SameSite=Lax`, no `Domain`, no `Max-Age` (a browser-session cookie). Value: 32 random bytes, base64url; the table keeps the SHA-256. | `Lax` is the weakest setting that still travels on a cross-site top-level `GET`, and it is not sent on a cross-site `POST`, an `<img>` or an `<iframe>`. `__Host-` stops a sibling subdomain planting one. No `Max-Age` so closing the browser ends it on the shared front-desk computers (Q1). |
| D3 | The OIDC session is opt-in at both ends: a client creates it only if `oauth_clients.oidc_session` is true, and consumes it only if true. `treato-health` is refused in code whatever the flag says, as `sso_not_for_health` already refuses a bound session (`authorize.rs:333-345`). | A client that never asked cannot be signed in behind the person's back. Health has its own sign-in and step-up transactions (`mobile_auth.rs`). |
| D4 | A bound session and an impersonation token (`act` or `impersonator_id`) never create an OIDC session. The binding is read from the `_binding` that `require_user_subject` returns (today discarded, `authorize.rs:324`) and refused with `sso_binding::refuse_if_bound`, not from `minting_assurance`, which answers "not bound" when the session row is missing or revoked (`authorize.rs:598-608`). | The route policy refuses bound sessions by default, and "a bound session's code is bound" (`authorize.rs` comment at `authorize_with_token`). A silent second app would have to carry the binding and the hospital's session rules into an app that never saw them. Refusing is the default posture; per-hospital opt-in is later. |
| D5 | The OIDC session stores the sign-in's `amr`, `acr` and `auth_time` (read from the signing-in session through `minting_assurance`) and copies them into every code it mints through `generate_auth_code`, which takes the stored `SessionAssurance` as an argument (today it derives it from `Claims`, and a cookie has none, so it would mint an empty one). It is never upgraded. A request for more (`acr_values` ranked above the stored `acr` under the order in Item 2, `max_age` older than `auth_time`, `prompt=login`) shows the login page. | The app must see how the person really signed in. `max_age` and `auth_time` are the OpenID Connect Core rule. |
| D6 | `end_session` ends the OIDC session and revokes every `sessions` row made from it (`sessions.oidc_session_id`). No back-channel logout. | RP-Initiated Logout 1.0 asks the OP to end its own session; telling other RPs is a different spec. Revoking the refresh tokens bounds other apps' access to the access-token lifetime. |
| D7 | Google and Apple sign-in is not part of Treato ID: the server's `/social/*` routes are switched off and no page offers it (Item 1). | Founder decision, 30 Oct 2026. It also removes the redirect, handoff and callback-cookie design that revision 1 had here, and the pre-hijack rule that went with it. |
| D8 | A person who used a social provider signs in by e-mail code; their `social_accounts` rows stay as history and are read by nothing that signs anyone in. | Production has 20 such accounts and all have a verified e-mail (founder, 30 Oct 2026), so no account is stranded and no merge or migration is needed. |
| D9 | Strings are ICU message JSON per locale, formatted by `intl-messageformat`; names of countries and languages come from the browser's `Intl.DisplayNames`; plurals from `Intl.PluralRules`. Locale files load on demand. | Translators and tools (Crowdin, Lokalise) read ICU. The four scripts and plural rules are in the browser already. A hand-written `t()` that does plurals would be the thing to get wrong. |
| D10 | Hosted-flow server errors carry a stable `code` **only for a caller that asks**: the hosted web sends the request header `X-Treato-Error-Codes: 1`, and a response layer on the hosted routes then adds `"code": "<code>"` to a JSON error body that has none. Without the header every body is byte-identical to today's. `ApiError::coded` (`{"error": "<code>", "message": "<text>"}`) stays for new routes only. | Text cannot be translated by the page; a code can. `ApiError::coded` moves the code into `error` and the text into `message` (`error.rs:157-158`), so converting an existing route to it would change what every app reads from `error`, and the plain shape drops the code (`error.rs:165-166`). Adding a field for everyone is still a change to the ten apps' bodies, so it is opt-in. A plain `ApiError` already stores a `code` (`error.rs:32`) that it never sends; the layer sends it. The web already reads a top-level `code` (`web/src/lib/errors.ts:16`). |
| D11 | `phone_countries` lives in the sign-in experience JSON (default `["IN"]`). The server refuses a number whose country is not listed, in every route that takes a phone, listed in F7. | One place decides; the picker only mirrors it. Today the server accepts any country and the SMS splitter mis-splits some. Phone-code sign-in itself does not change (founder, 29 Oct: no new SMS features). |
| D12 | No account is stored without an `Admitted` proof. `SignupRuleStore::admit(ctx)` (storage crate) returns it or a refusal code; `UserStore::create_admitted(&Admitted, &User)` is the only production way to insert a user. A site that is exempt by design says so with `Admitted::exempt(reason)`. A test fails on any production file that builds a `User` (`User::new(`, `User::new_with_phone(`) and is not on an allowlist naming each site and its reason. | Eleven creation sites, one new rule: a rule that has to be remembered at each site will be forgotten at the twelfth. A grep for `users().create(` cannot find sites that call it on another line or through a local variable (`email_otp.rs:702-703`, `health_otp.rs:733-734`, `admin_users.rs:505`, `sso_flow.rs:521` via `create_in`), and `create_in(` also matches `sessions().create_in` and `credentials.rs`. Every creation starts by building a `User`, so that is the stable thing to grep, and the type makes a forgotten check a compile error. The plain `create` and `create_in` stay `pub` because they live in the storage crate and are used by the handlers' tests; `pub(crate)` would hide them from production too. |
| D13 | Email templates are slot overrides with a closed variable list, rendered inside the existing Rust layout. No HTML, no URL fields, no template language. | A console that can write HTML into e-mail from Treato's domain is a phishing tool for whoever reaches it. Wave 4 made the same choice for JWT templates (`tokens-developers-wave4.md` D5). It costs layout freedom Clerk's WYSIWYG editor gives. Today's Rust templates have no slots and many do not escape their values (Item 7), so the first step is to refactor them into named slots. |
| D14 | The SMS item is a read-only catalogue of DLT templates with a preview. | Nothing in this repository composes an SMS; Message Central owns the text. Editing a row that nothing reads would be a control that does nothing. |
| D15 | Branding is a typed document (logo asset, accent colour, login message) on `oauth_clients.branding` and `organizations.branding`. No stylesheet, no HTML, no SVG. `custom_css_url` is ignored and cleared. The existing `logo_url` column is kept and served as it is by `GET /clients/:id/branding` (apps and the consent page read it); the hosted login never uses it, and it is not imported (the server does not fetch URLs). | The page is a trust surface in an approved frame. WorkOS allows custom CSS and says it "applies globally across all AuthKit pages"; we do not need that reach and cannot audit it. |
| D16 | Uploaded images (avatars, logos) are decoded, size-limited, re-encoded and stored in Postgres (`image_assets`), served from `/media/:id/:hash` with `nosniff` and a year of cache (not `/assets/`, which is Vite's output directory, `web/vite.config.ts:12`). | Treato ID has no object store and the founder's rule is no new infrastructure for a wave. A 256 by 256 JPEG is about 20 KB. Re-encoding strips EXIF (location) and any polyglot payload. |
| D17 | Passkey offer state is per account on the server: shown count, last shown, and an opt-out. | The "client counts" rule never worked (nothing counts). Per-account state survives a cleared browser and a second device; the cost is that a decline on a laptop also quiets the phone, which the three-time cap bounds. |
| D18 | Passkey rename is `PUT /2fa/passkeys/:id`. | The CORS layer allows `PUT` and not `PATCH` (`routes.rs:642` comment). |
| D19 | The account pages use the server routes that exist. The only new account routes are the avatar, the passkey rename, the OIDC session row, the locale and the domain removal. | Most of Item 9 is missing screens, not missing routes. |
| D20 | `POST /authorize` sets the OIDC cookie only when `web_session::origin_allows` passes (`web_session.rs:126`). | `POST /authorize` and `POST /oauth/authorize` are public routes behind a CORS layer with credentials and check only a bearer (`routes.rs:112, 116`; `authorize.rs:282-295`). Without an origin check, a page on another site could plant an OIDC session in a victim's browser with an attacker's bearer (fixation). The hosted page posts from the issuer's own origin and passes. |

### Findings that shape the design

*   **F1. `GET /authorize` never sees a user.** `authorize.rs:50-56` takes an optional `Extension<Uuid>`; the
    route is in the public group (`routes.rs:111-116`, with the `/oauth/authorize` alias at `:115`) with no
    layer that sets it. The consent HTML branch (`authorize.rs:186-218`) is unreachable. Item 2 resolves the OIDC cookie inside the handler and leaves
    that branch alone.
*   **F2. The cookie cannot serve `/authorize/consent`.** That route is behind `auth_middleware`
    (`routes.rs:251-252`) and its comment says the user comes only from the bearer. So a third-party
    client that needs consent after an OIDC session falls back to the login page (a Non-Goal).
*   **F3. The page parks the OAuth request itself.** For hospital SSO the hosted page stores the request
    in `sessionStorage` under a `flow_id` (`oauth.ts`, `beginSsoFlow`) and the server never holds the
    app's `state` or PKCE. The OIDC session does not change that: `GET /authorize` passes the request
    parameters on to the login page, and `POST /authorize` carries them back.
*   **F4. (Removed with Item 1.)** It was Apple's cross-site callback cookie.
*   **F5. `phone_attach` already guards the right things** (proof once per attach, 5 sends per 10
    minutes, one fixed refusal text for any unusable number). The phone page calls it and adds no rule.
*   **F6. The hosted page has no `lang` handling and the card must not wrap its primary action**
    (`auth-ui` skill). Tamil and Telugu strings run 30 to 50 percent longer than English; the card's
    buttons need shorter wording, not wrapping. The screenshot check at 360 px in each locale is a
    commit gate.
*   **F7. Phone validation is in many places.** Message Central's `normalize_phone` treats the last ten
    digits as national (`message_central.rs:371-381`) and `+91` as the default for short input; a
    Singapore number of ten digits in all goes out as Indian. The other copies: `storage/users.rs:689`,
    `otp.rs:491` (`is_valid_phone`), `phone_attach.rs:495`, `phone.rs:1116` (the hosted
    `/phone/otp/request` start endpoint), `recovery_ladder.rs:234`, `admin_users.rs:272` and
    `organizations.rs:292` (invitations, 8 to 15 digits). All are replaced by one function with a
    per-country length table (LG3). A second hard-coded `+91` chip sits at `UniversalLogin.tsx:1082`.
*   **F8. The public sign-in experience has no client.** `GET /sign-in-experience`
    (`sign_in_experience.rs:329`) answers one document for everyone; per-app sign-up mode and branding
    need `?client_id=`, and the answer is cacheable per client.
*   **F9. State on redirects.** `authorize_with_token` appends `state` raw twice (`authorize.rs:486, 539`),
    which is `POST /authorize`, the path every hosted sign-in uses; `build_redirect` (`:915`, reached only
    when a user id is present, so unreachable today) and `redirect_error` (`:969`, reachable today, for
    example `invalid_scope`) do the same. All four URL-encode `state` in the same commit as the new error
    redirects.
*   **F10. Erasure keeps the user row.** `erasure.rs` deletes only the rows named in `ERASED_TABLES`
    (`:73-80`, run at `:703-711`) and turns the `users` row into a tombstone (`UPDATE users SET status =
    'deleted' ...`, `:716-731`); the row itself goes after the tombstone retention, 365 days by default
    (`:52`, `retention.rs:71`). So an `ON DELETE CASCADE` from `users` fires a year after erasure. Every new
    table that holds personal data (`oidc_sessions`, `image_assets`, `passkey_prompt_state`) is added to
    `ERASED_TABLES` by its own commit.
*   **F11. Error bodies have three shapes.** `{"error": "<text>"}` (plain `ApiError`),
    `{"error": "<code>", "message": "<text>"}` (`ApiError::coded`) and `register::ErrorResponse`
    (text only, no stored code; used by `register.rs` and others). D10 keeps all three for callers that
    do not ask.

### Build order

Server and web items touch different files, so they run in parallel, with one exception: six commits
edit `web/src/pages/UniversalLogin.tsx` and are serial, in this order: LG1b, LG3, SR4, PK2, OS6, BR3.

1.  **OS1 to OS5** (OIDC session server) in parallel with **SR1 to SR3** (sign-up rules) and **BR1**
    (image assets). They share no file except `routes.rs`, `route_policy.rs`, `mobile_auth.rs`,
    `audit.rs` and `erasure.rs`, which each commit edits at its own lines.
2.  **LG1a** (the translation layer and English catalog) before any other web commit that adds a string.
    From LG1a on, new strings go in the catalog, never as literals.
3.  **PK1** (passkey state), **TP1, TP2** (template model and routes), **LG2 to LG5**.
4.  The `UniversalLogin.tsx` series above, then the console pages (TP3, BR4) and the account pages
    (AC1 to AC5).
5.  **DOC1** (docs) last.

### Item 1. Social sign-in: cut, and where it is switched off

**Decision (founder, 30 Oct 2026).** Google and Apple sign-in is removed everywhere: Treato ID's hosted
sign-in, treato-clinic, treato-website and the apps. There is no linked-accounts page, no social button
on the hosted page, no `social_link` or `social_unlink` step-up and no hosted handoff. Another agent does
the removal in its own commits; this section records only the design rule for the server and what
replaces it, so the other items (sign-up rules, error codes, account pages) can rely on it. Revision 1's
hosted social design (redirect, handoff, callback cookie, linking, the auto-link rule) is deleted, and so
are the review findings that only concerned it.

**Server rule.**

1.  Every `/social/*` route is switched off for everybody, with no flag: `POST /social/token`,
    `GET /social/google/authorize`, `GET /social/google/callback`, `GET /social/apple/authorize`,
    `POST /social/apple/callback`, `GET /social/accounts`, `POST /social/link`,
    `DELETE /social/accounts/:provider`. Each answers one small public handler,
    `410 Gone {"error": "social_sign_in_removed", "message": "Sign in with Google or Apple is no longer
    available. Use your e-mail address."}` (a new refusal code on a route that no current app should
    call). A stub rather than a removed route, because an unknown `GET` falls through to the single-page
    app's `index.html` with a 200 (`routes.rs:1067-1079`), which a stale app build would read as HTML. The
    three `route_policy.rs` rows for the protected social routes go with the routes.
2.  `GET /sign-in-experience` answers `social: []` whatever the stored document says, and the default
    becomes empty (`sign_in_experience.rs:214`). The field stays so apps that parse it keep working. A
    stored `["google","apple"]` must still load (old rows), and a console save with a non-empty `social`
    is refused with `social_sign_in_removed`.
3.  What stays, because other flows share it: generic upstream OIDC providers and hospital SSO are
    unchanged. `complete_social_web_login` and `issue_social_session` are also called by the upstream
    flow (`upstream.rs:800`) and by tests (`org_sign_in.rs:906`, `mfa_policy.rs:563`); the removal agent
    may move them to a neutral module but must not break those callers.
4.  The `social_accounts` rows stay as history. Nothing that signs a person in reads them. Erasure keeps
    deleting them (`ERASED_TABLES`, `erasure.rs:88`).
5.  What replaces it: the 20 production accounts with a provider link all have a verified e-mail
    (founder, 30 Oct 2026), so they sign in with the e-mail code the hosted page already offers. No
    migration, no account merge. The social account-creation site (`social.rs:452`) disappears, so
    it is not in the Item 6 list.

**Tests (the contract for the removal commits, not built in this wave).**
`social_routes_answer_410_with_code` (every route above, including a `GET` that would otherwise reach the
single-page app); `sign_in_experience_social_is_empty_even_when_stored`;
`email_code_signs_in_an_account_that_has_a_social_row`; ‡ `upstream_oidc_sign_in_unchanged`; ‡
`hospital_sso_sign_in_unchanged`.

**Before the production deploy (a founder action, not an agent's).** Re-run, read-only, the count of
accounts that have a `social_accounts` row and neither a verified e-mail nor a verified phone, and expect
zero. The 20 and the verified e-mail claim are the founder's statement, not something this design
verified.

### Item 2. Sign-in across apps: the OIDC session, `end_session`, `prompt` and `login_hint`

**Problem.** Section "The Problem", 2.

**Design.** Five parts.

**(a) The OIDC session row.** Created by `POST /authorize` and its `POST /oauth/authorize` alias (the
hosted page's finishing call, which has a verified bearer) when all of these hold, else not at all:

*   the client has `oidc_session = true` and is not `treato-health` (D3);
*   the request passes `web_session::origin_allows` (D20);
*   the bearer's `sid` names a live `sessions` row of this user; the binding that `require_user_subject`
    returns shows no SSO organization (`sso_binding::refuse_if_bound`), and the token has no `act` or
    `impersonator_id` (D4);
*   the request's `prompt` is not `none` (it never reaches here with a bearer).

It stores the user, the cookie hash, `auth_time`, `amr` and `acr` copied from the session
(`minting_assurance`, `authorize.rs:578-609`; the phone, e-mail, password and passkey paths record `amr` today
(`amr::method`), and OS2's `code_carries_original_amr_acr_auth_time` runs once per method so an empty
row cannot ship), device and address for the sessions list, and the idle
and absolute deadlines (Q1). A browser that already holds a live OIDC cookie for another row has that row
ended with reason `replaced` (fixation). The response of `POST /authorize` gains the `Set-Cookie`. The
code it mints carries `oidc_session_id` (a new column on `authorization_codes`) so that `POST /token`
can write `sessions.oidc_session_id` on the app's session (`token.rs:470-490`).
`generate_auth_code` changes signature to `(state, user_id, assurance: SessionAssurance, sso_org_id:
Option<Uuid>, oidc_session_id: Option<Uuid>, params)` and the consent-branch caller is updated; the
stored assurance, not `minting_assurance` (which answers a default when there are no `Claims`,
`authorize.rs:925-934`), goes into the code.

**(b) `GET /authorize` reads it.** After the existing parameter checks (client, redirect URI, scopes,
PKCE) and before the redirect to the login page:

```text
prompt tokens: none | login | consent | select_account (others ignored; "none" with any other = invalid_request)
fresh_needed = prompt has login or select_account
            or max_age given and now - auth_time > max_age        (max_age=0 is prompt=login)
            or acr_values given and stored acr does not satisfy it      (order below)
            or login_hint given and it does not match the session user's e-mail or phone
session = resolve(cookie)   // row live, user Active, within idle and absolute, never read for Health or a flag-off client
if session and client.oidc_session and not fresh_needed:
      if client.first_party or an existing consent covers the scopes  -> mint code (existing generate_auth_code path),
                                                                          audit Session.Oidc.Reused, redirect
      else                                                            -> fall through (Non-Goal: consent needs a bearer)
if prompt has none  -> redirect_uri?error=login_required|interaction_required|consent_required&state=<encoded>
if prompt has select_account and session usable -> /universal-login?...&continue=1   (the "Continue as" screen)
else -> /universal-login?<all request params, now including prompt, login_hint, max_age, acr_values, ui_locales>
```

**Parameters.** `AuthorizeRequest` gains `login_hint`, `max_age` and `ui_locales` as `Option<String>`, and
the PAR merge (`authorize.rs:58-91`, which overrides nine fields today) gains `prompt`, `login_hint`,
`max_age`, `acr_values` and `ui_locales`, so a pushed request keeps them. A `max_age` that is not a
non-negative integer is an `invalid_request` error redirect (once `redirect_uri` is validated), not the
plain 400 that typed `Query` extraction would give.

**`acr_values` order.** `urn:treato:baseline` < `urn:treato:mfa` < `urn:treato:strong`
(`session.rs:90-92`, `authorize.rs:110`). The stored `acr` satisfies the request when it ranks at or above
the lowest-ranked known value requested (the parameter is a preference list, OpenID Connect Core
§3.1.2.1). An unknown value is ignored; a request with no known value is as if it were absent. Treato
Health keeps its own strict validation unchanged (it is validated only for Health today); no other
client gets `invalid_request` for it.

`login_hint` is shown prefilled and never changes what the server answers about an account (no
existence signal). The page reads it, then removes it from the address bar and history
(`history.replaceState`), because it can be a phone number or address and URLs reach logs and referrers.
`ui_locales` picks the page language (Item 5).

**(c) "Continue as".** `GET /oidc-session` (public, cookie, same-origin check) answers
`{name, identifier_masked, expires_at}` or `401`, and `POST /authorize/continue` (same-origin check,
cookie, the request's OAuth parameters) answers the same JSON as `POST /authorize` or
`{"error":"login_required"}`. The screen shows "Continue as A. Kumar (a***@x.com)" with "Use another
account", which ends the OIDC session and shows the login. It is the answer to `prompt=select_account`.

**(d) `end_session`.** `GET|POST /end_session` with `id_token_hint`, `client_id`,
`post_logout_redirect_uri`, `state`, `ui_locales` (RP-Initiated Logout 1.0, §2). Its confirmation page
posts to `POST /end_session/confirm`.

1.  Verify `id_token_hint`: our signature and issuer, `aud` equal to `client_id` if given, `exp`
    **ignored** (the spec says the OP should accept an expired token). ID tokens are signed by
    `RsaKeyPair::sign_id_token` (`keys.rs:179`), not by `JwtService`, so the check is a new
    `verify_id_token_hint` next to the existing verify paths in `crates/auth/src/jwt.rs` that skips only the
    expiry check, using the `jsonwebtoken` validation options rather than hand-written parsing. An access
    token (array `aud`) is refused as a hint, as in `jwt.rs:1370-1402`.
2.  The hint's `sid` (the app session's id; added to the ID token in OS5) gives the app session and its
    `oidc_session_id`. If the cookie names a row for a different user than the hint, the request is
    treated as suspect: confirmation page, nothing ended (spec §3 on `sid` mismatch).
3.  With a valid hint: end the OIDC session (reason `end_session`), revoke its app sessions, clear the
    cookie, audit `Session.Oidc.Ended`, then redirect to `post_logout_redirect_uri` if it is an **exact**
    match for one of the client's registered `post_logout_redirect_uris` (https, or a custom scheme for a
    native client), with `state` encoded; otherwise show the hosted "You are signed out" page.
4.  With no hint, or one that fails: no redirect (the spec forbids it) and a confirmation page,
    "Sign out of Treato ID on this browser?", whose button is a same-origin `POST`. A bare
    `<img src="/end_session">` from another site therefore ends nothing.

Discovery gains `end_session_endpoint` and `id_token` carries `sid` (`IdTokenClaims` is built in `token.rs`,
`device.rs:362-412` and tests, and every builder is updated). `oauth_clients` gains
`post_logout_redirect_uris`. Apps' own sign-out still revokes the refresh token (`/logout`); `end_session`
is the "everywhere on this browser" button and the apps decide which one to call.

**(e) Who else ends it.** Anything that revokes sessions for a reason of safety ends the user's OIDC
sessions in the same transaction. The chokepoint is the storage primitives, not each handler:
`SessionStore::delete_all_for_user` (`sessions.rs:618`) and `revoke_all_except` (`:768`) also call
`oidc_sessions().end_all_for_user`, and the single-session revoke ends the one row its session points at.
That covers every real path: `PUT /password` (`account.rs:175`), the e-mail and SMS password resets
(`password.rs`, `password_reset.rs`), the first-sign-in password change (`password_change.rs`),
revoke one and revoke all (`security.rs:222, 414`), suspension, ban and deletion (`admin.rs:255, 563,
808, 847`), TOTP and passkey removal (`totp.rs:449`, `passkey.rs:411`), the recovery ladder
(`recovery_ladder.rs`), the phone change (`phone.rs:1088`) and `admin_users.rs` `end_all_sessions`. Each
of these has a test through the primitive. (`revoke.rs` is `/token/revoke` and does not end an OIDC
session: an app's logout is local.)

*   "Sign out everywhere" (`security.rs:721`) keeps the caller's own session and so keeps the OIDC row
    that session points at; every other row ends.
*   `DELETE /web/session` ends the OIDC row named by this browser's OIDC cookie and clears the cookie
    (signing out of Treato ID's own pages also signs this browser out of the apps; the reverse does not
    hold, because an app's logout is local by default). Rows in the person's other browsers stay.
*   Erasure deletes the person's rows (F10) and does not wait for the user row to go.

**How it fits the rest (the cross-app session and the existing parts).**

| | Console cookie `__Host-treato_session` | OIDC cookie `__Host-treato_oidc` |
|---|---|---|
| Created by | `POST /web/session`, hosted sign-in with no client only | `POST /authorize` and its alias, same-origin only, a flagged client, not Health, not bound, not impersonation |
| Table | `sessions` + `browser_secret_hash` | `oidc_sessions`; app sessions point back at it |
| `SameSite` | `Strict` | `Lax` |
| Read by | `auth_middleware` (cookie branch), `admin_middleware` | exactly: `GET /authorize` and `GET /oauth/authorize`; `POST /authorize` and `POST /oauth/authorize` (to end a `replaced` row); `POST /authorize/continue`; `GET /oidc-session`; `GET\|POST /end_session`; `POST /end_session/confirm`; `DELETE /web/session` (ends this browser's row). `GET\|DELETE /account/oidc-session` identify the person by the bearer or the console cookie and list by user id, not by this cookie |
| Origin check | `origin_allows` on every request | none on the top-level `GET`s (a cross-site navigation is the point); `origin_allows` on every `POST`, on `DELETE /web/session` and on `GET /oidc-session` (D20) |
| Console power | yes, with the second-factor `amr` rule for admins | none: no admin route, no `Credential::OidcSession`, no `Claims` built from it |
| Bound sessions | refused by `route_policy.rs` | never created, never read (D4) |

*   **Console access.** `docs/designs/console-access.md` stays true: console routes take only the console
    cookie. A test walks every route class (the router-walk pattern of `tokens-developers-wave4.md`,
    M3a) with only the OIDC cookie and expects `401` or `403`, and public routes to answer as without it,
    and asserts that the routes that read the cookie are exactly the list in the table above. In the
    in-process harness `console_cookie_shim` (`test_support.rs:398`) overwrites `Cookie` on `/admin`,
    `/clients` and `/organizations` paths when a bearer is present, so a test that sends the OIDC cookie
    with a bearer sets the raw-request header (`x-test-raw`); the OS3 cookie helper does it.
    `POST /web/session` is not touched and still refuses any session with a client id.
*   **Route policy.** The new protected routes (`GET` and `DELETE /account/oidc-session`) are declared in `route_policy.rs` as `Refuse`. A bound session reaches none of them; it
    also has no OIDC row to list.
*   **Same browser, both cookies.** Signing in for an app does not create a console cookie and the
    reverse; a person can hold both. The sessions page lists the OIDC session as one row, "Signed in to
    apps in this browser", with "Sign out" (`DELETE /account/oidc-session`, which needs no step-up: it only
    reduces access).
*   **Treato Health.** Nothing changes. Health's client flag is false and refused in code; it neither
    creates nor reads the cookie; its `acr_values`, `purpose` and step-up transaction checks in
    `/authorize` run before any OIDC code and are untouched; its sessions never carry
    `oidc_session_id`, so `end_session` never revokes one; the ID-token `sid` gains no Health consumer
    (the Health app parses a strict schema, and `id_token` for Health is not changed: `sid` is added only
    for clients with `oidc_session = true`). A characterization test pins Health's `/authorize` and
    `/token` outputs.

**Data model.**

```text
oidc_sessions
  id UUID PK, user_id UUID NOT NULL -> users ON DELETE CASCADE,
  secret_hash TEXT NOT NULL UNIQUE,
  created_at, last_seen_at, idle_expires_at, absolute_expires_at TIMESTAMPTZ NOT NULL,
  auth_time TIMESTAMPTZ NOT NULL, amr TEXT[] NOT NULL, acr TEXT,
  user_agent TEXT, ip TEXT, country_code TEXT,
  ended_at TIMESTAMPTZ, ended_reason TEXT CHECK (ended_reason IN
     ('end_session','replaced','revoked','password_change','admin','expired'))
  INDEX (user_id) WHERE ended_at IS NULL
sessions.oidc_session_id UUID NULL -> oidc_sessions ON DELETE SET NULL   (+ index)
authorization_codes.oidc_session_id UUID NULL
oauth_clients.oidc_session BOOLEAN NOT NULL DEFAULT FALSE
oauth_clients.post_logout_redirect_uris JSONB NOT NULL DEFAULT '[]'
sign_in_experience JSON: oidc_session {idle_minutes, absolute_hours}   (no migration; validated)
```

One migration, `<n1>_oidc_sessions.sql`, additive. It also seeds a `retention_policies` row for the
new class `oidc_sessions_ended` (30 days, legal basis "Security operations", in the form of
`034_retention_schedule.sql:45-70`). A retention class touches more than the migration:
`retention::class::ALL` (a fixed `[&str; 14]`, now 15), the `RetentionSchedule` field, `from_config`,
`from_policies` and `days` in `storage/src/retention.rs`, and the worker's delete step in
`handlers/retention_admin.rs` (~319). **Erasure:** `oidc_sessions` (by `user_id`) is added to
`ERASED_TABLES` (F10) and the erasure proof gains its counter; the foreign key's cascade is a backstop, not
the mechanism. Rollback note: old code ignores the table and the
columns; `DROP TABLE oidc_sessions`, the four columns and the `retention_policies` seed row, then remove `<n1>` from `_sqlx_migrations`. The
cookie then names nothing and every app asks again.

**UI.** Hosted: "Continue as" screen, "You are signed out" screen, and the end-session confirmation, all
`SignInFrame` pages. Console, Applications edit form: a switch "Share sign-in with other apps" and a list
"Sign-out redirect addresses" (https, exact; native custom scheme allowed for a native client), both
behind the existing `ClientChange` step-up. Account Sessions page: the one OIDC row.

**Tests that fail first.** Server (in-process harness): `flagged_client_post_authorize_sets_oidc_cookie` (fails today); `second_client_gets_code_without_login_page`
(today: redirects to `/universal-login`); ‡ `flag_off_client_never_creates_or_reads_cookie`;
‡ `health_never_creates_or_reads_cookie` and ‡ `health_authorize_and_token_unchanged` (characterization);
‡ `bound_session_creates_no_oidc_session` (D4); ‡ `impersonation_token_creates_none`;
`prompt_none_without_session_is_login_required_redirect_with_encoded_state`;
`prompt_none_with_other_value_is_invalid_request`; `prompt_login_shows_login_and_replaces_session`;
`max_age_older_than_auth_time_shows_login`; `acr_values_above_stored_shows_login`;
`login_hint_of_another_user_shows_login_and_gives_no_existence_signal`;
`login_redirect_carries_prompt_acr_login_hint_max_age_ui_locales` (fails today);
`code_carries_original_amr_acr_auth_time`; ‡ `third_party_without_consent_falls_back_to_login`;
`suspended_user_session_refused` (asserted with a live row, so it fails first); `idle_and_absolute_expiry_refused`;
`password_change_ends_oidc_sessions`; `revoke_all_ends_oidc_sessions`; `revoke_one_session_ends_its_oidc_row`;
`sign_out_everywhere_keeps_the_callers_oidc_row`; `erasure_removes_oidc_rows`;
`web_session_delete_ends_this_browsers_oidc_row_but_not_the_reverse`;
‡ `oidc_cookie_alone_gets_401_on_every_protected_and_admin_route` (router walk, plus the exact-reader list);
‡ `console_cookie_conversion_still_refuses_client_sessions`; `end_session_with_valid_hint_revokes_all_app_sessions`;
`end_session_accepts_expired_hint`; `end_session_unregistered_redirect_never_redirects` (asserts the hosted signed-out page as `Location`, which
today's single-page-app fallback cannot give);
`end_session_without_hint_shows_confirmation_and_ends_nothing`;
`end_session_hint_for_other_user_is_suspect`; `discovery_lists_end_session_endpoint`;
`redirects_encode_state` (fails today: `POST /authorize`, `authorize.rs:486, 539`, and `redirect_error`);
`cross_origin_post_authorize_sets_no_cookie` (D20); `max_age_not_an_integer_is_an_error_redirect`;
`par_request_keeps_prompt_login_hint_max_age_acr_ui_locales`; `acr_order_baseline_mfa_strong`;
`access_token_refused_as_id_token_hint`. Tests that pass on the parent commit by design carry ‡ and are
run there first (negative tests of a cookie nothing reads yet); each commit leads with a positive test
that fails today, listed in the commit table. Web: the continue screen, the confirmation
page, `login_hint` removed from the URL after read.

### Item 4. Passkey enrolment prompt

**Problem.** Section "The Problem", 4.

**Design.** Replace the unexplained dialog with an offer screen, and keep the one silent path that the
browser itself announces.

*   **Silent (kept):** a sign-in by password on a browser whose `getClientCapabilities()` says
    `conditionalCreate` tries the conditional create with no screen. Chrome's documentation: it works
    only after a password autofill, shows a notice on success and nothing on failure.
*   **Offer (new):** for any other sign-in of an account with no passkey, on a device where
    `isUserVerifyingPlatformAuthenticatorAvailable()` is true, and where the server says the offer is due,
    the page shows, before the app redirect and after the terms step, a `SignInFrame` card:
    "Sign in faster next time. A passkey lets you sign in with your fingerprint, face or screen lock on
    this device. There is no code to wait for and nothing to remember." Buttons: **Create a passkey**
    (primary; opens the device dialog now, with the reason the person just read), **Not now**,
    **Don't ask again**. A cancelled device dialog counts as "Not now". The OAuth redirect continues in
    every case; the offer never blocks it past the person's click.
*   **When it is due (D17).** `GET /passkey/prompt` answers `{due, reason}` and `POST /passkey/prompt`
    `{outcome: "created"|"later"|"never"}` records it. Due when: no passkey, not opted out, shown fewer
    than three times, last shown at least 14 days ago. The hosted page asks only after sign-in, with the
    new token. `GET /passkey/promote` stays for old callers.
*   **Not offered** in a non-OAuth sign-in to a console admin (they are asked to enrol a second factor
    elsewhere, `UniversalLogin.tsx:814-976`), during a forced MFA enrolment, for Treato Health, or when
    the sign-in used a passkey.
*   **Knowing how the person signed in.** `completeLogin(token, 'password' | 'otp')`
    (`UniversalLogin.tsx:252`) cannot say it: passkey sign-in (~672), TOTP and backup-code MFA (~725,
    ~747), passkey MFA (~779), register and enrolment (~725, ~934) and LDAP (~1023) all pass `'password'`.
    PK2 widens the argument to the real method (`'password' | 'otp' | 'passkey' | 'totp' | 'ldap'`, and
    the passkey-MFA path passes `'passkey'`), so "not offered when the sign-in used a passkey" and "silent
    create only after a password" can be implemented and tested.

**Data model.** `<n7>_passkey_prompt_state.sql`: `passkey_prompt_state(user_id PK -> users ON DELETE
CASCADE, shown_count INT NOT NULL DEFAULT 0, last_shown_at TIMESTAMPTZ, opted_out BOOLEAN NOT NULL
DEFAULT FALSE)`. Added to `ERASED_TABLES` in `erasure.rs` (F10: the user row stays as a tombstone for a
year, so the cascade is not the erasure).

**Routes.** `GET /passkey/prompt`, `POST /passkey/prompt`: protected; declared `Refuse` for a bound
session (a bound session never reaches the offer).

**Tests that fail first.** `fresh_account_is_due`; `third_show_ends_the_offer`; `erasure_removes_prompt_state`;
`later_waits_fourteen_days`; `never_is_final`; `has_passkey_is_not_due`; ‡ `bound_session_refused`; (route-policy test: the new routes are `Refuse`)
web: `login_method_is_passkey_after_passkey_sign_in`; `otp_sign_in_shows_offer_not_a_dialog` (fails today: `completeLogin` calls
`silentPasskeyEnrollment` first); `not_now_continues_the_redirect`; `cancelled_dialog_counts_as_later`;
`password_sign_in_with_conditional_create_shows_no_screen`.

### Item 5. Languages and the country picker

**Problem.** Section "The Problem", 5.

**Design.**

*   **Web.** `web/src/lib/i18n/` holds `index.ts` (detect, load, format), `locales.ts` (the enabled
    list, in code), and `web/src/lib/i18n/messages/<locale>.json` (one path everywhere in this document) (ICU, flat ids such as `login.identifier.label`). English
    is the source; every other file must have exactly its ids (a test fails on a missing or extra id, and
    on an id used in code but absent from English). Detection order: `ui_locales` (first supported tag),
    `?lang=`, the person's choice in `localStorage`, `users.locale` after sign-in, `navigator.languages`,
    `en`. `<html lang>` and `dir` are set. A language switcher (a small select) sits in the card's footer
    beside Privacy and Terms. Locale files load on demand, so English users download nothing extra.
*   **What is translated.** Everything on the hosted pages (login, register, OTP, password, MFA,
    recovery, magic link, consent, device, status pages, the new pages of this wave) and the account
    pages. Console pages stay English (staff tool).
*   **Server errors (D10).** The hosted routes' error bodies get a `code` for a caller that sends
    `X-Treato-Error-Codes: 1` (the hosted web's API client does; the CORS layer allows the header). Apps
    that do not send it receive today's bodies byte for byte. The first step of LG2 is an inventory (a
    test enumerates every `ApiError` and `register::ErrorResponse` reachable from the hosted routes and
    fails on one without a code; the count is not known today and is the commit's output). A plain
    `ApiError` already stores a code, so the layer only has to send it; the `ErrorResponse` sites (in
    `register.rs`, `register_email.rs`, `login.rs` and the other handlers LG2 lists) are converted to
    `ApiError` constructors that build the identical plain body. `errors.ts` maps code to message id; a
    text-only error from a route outside that list still shows as sent. New routes in this wave use
    `ApiError::coded`.
*   **Country picker.** A combobox with the country name (`Intl.DisplayNames` in the page's locale), the
    flag emoji and the dial code, searchable by name or code, built on the existing shadcn parts. It
    offers only `phone_countries` from the public sign-in experience. With one country it is a
    fixed `+91` chip and not a control. The page sends E.164 (`+` and digits), never relies on a
    hard-coded `+91` (`UniversalLogin.tsx:318, 340, 1082`, `RegisterPage`, the phone pages), and pastes of
    `+44 ...` or `0044 ...` set the country. National-number validation for the picker's countries uses a
    small table (min and max national digits per country, generated and committed, with the generating
    script) not a phone library.
*   **Server.** `phone_countries` (default `["IN"]`) is validated in the sign-in experience. One function
    `phone::normalize(input) -> Result<E164, PhoneError>` (country table, per-country length, India's
    `6-9` leading digit) replaces every validator in F7: `otp.rs::is_valid_phone`,
    `phone_attach.rs::is_valid_phone`, `phone.rs::is_valid_phone` (`/phone/otp/request`),
    `recovery_ladder.rs`, `admin_users.rs`, `organizations.rs::normalize_phone` (invitations, 8 to 15
    digits), `storage/users.rs::normalize_phone` and `message_central.rs::normalize_phone`, and a number outside
    `phone_countries` gets the same fixed refusal text as an unusable one (no hint which). Message
    Central receives `countryCode` and the national number from the table, which fixes F7. Health's own OTP
    route is not changed; a characterization test pins what it accepts.
*   **Locale on the account.** `users.locale` (nullable; one of the enabled tags). `PUT /profile` gains
    `locale`. Emails use, in order, the recipient's `users.locale`, the `ui_locale` the request carried
    (every hosted start endpoint accepts it), `Accept-Language`, `en`.
*   **E-mail text.** The shipped copy for each template and locale is a data file
    (`crates/common/templates/<key>.<locale>.json`, embedded), read through the same slot mechanism as the
    overrides in Item 7 (after the slot refactor of TP1; today's templates have none), so "shipped" and "edited" are one code path. Translated at launch: e-mail code,
    magic link, verification, password reset, welcome, both invitations, account recovery, new-sign-in
    notice. The rest stay English, in a list in a test that says so, and show "English only" in the
    console.
*   **SMS.** Not translated: Message Central's registered template decides (Item 7).
*   **Consent notices** keep their own `language` column. The privacy page (Item 9) offers the notice in
    the person's language when a row exists, else English, and says so. A translated notice needs
    legal review and is a founder action. English alone is, on secondary sources, enough under DPDP Rule 3
    ("English or any Eighth Schedule language"); the hosted translations are not a compliance step.
*   **Fonts.** No web font is shipped. The four scripts render from system fonts on Android, iOS, macOS
    and Windows. The screenshot gate (`web/scripts/shots.mjs`) runs each locale at 360 and 1280 px, light, on
    the login, OTP and consent pages; a missing-glyph box fails the commit and the fix is a self-hosted
    Noto Sans subset.

**Data model.** `<n4>_user_locale.sql`: `ALTER TABLE users ADD COLUMN locale TEXT CHECK (locale IN
('en','hi','te','ta','bn','kn'))`. The sign-in experience JSON gains `phone_countries`.

**Tests that fail first.** Web: every locale has exactly English's ids; no literal English string in a
hosted page (a lint test greps JSX text nodes in the listed files); `ui_locales=te` selects Telugu with
fallback; plurals in `hi` and `bn`; the picker lists only enabled countries and is a fixed chip with one;
paste of `0044...` sets the country. Server: `number_outside_phone_countries_gets_the_fixed_refusal`;
`uae_nine_digit_number_splits_correctly` (fails today: last-ten rule);
`singapore_ten_digit_total_is_not_sent_to_india` (fails today: `countryCode=91`);
`every_phone_taking_route_applies_phone_countries` (one case per validator in F7); `india_rules_unchanged`;
`health_otp_accepts_what_it_accepted` (‡); `email_uses_recipient_locale_then_request_locale`;
`every_template_in_the_translated_list_has_every_locale`; `hosted_error_has_code_only_when_asked` (the inventory test, and a byte-identical body without the header).

### Item 6. Sign-up rules

**Problem.** Section "The Problem", 6.

**Design.**

*   **Policy per app.** A row per client (and one default row for no client): `mode` is `open` or
    `restricted`; `block_disposable` is a boolean. Lists: entries of kind `email`, `email_domain`
    (matches `x.com` and `*.x.com` as a whole domain label, like Clerk's wildcards) and `phone`
    (E.164), each `allow` or `block`, per policy. Entries are normalised (lowercase, ASCII or
    punycode-decoded-rejected domains, no unicode), and a block on `a@x.com` also blocks `a+anything@x.com`
    (Clerk's behaviour for provider separators; no Gmail dot folding, as Clerk). Caps: 5,000 entries per
    policy.
*   **Rules, in order** (`SignupRuleStore::admit(ctx) -> Admitted | Refuse(code)`, D12):
    1.  an identifier matching an `allow` entry is admitted (allow wins over block, Clerk's rule);
    2.  an identifier matching a `block` entry is refused (`sign_up_blocked`);
    3.  `block_disposable` and an address whose domain is on the committed disposable list is refused;
    4.  `restricted` mode admits only an identifier that has a pending organization invitation, or whose
        address is on a verified organization domain with auto-join, or that was matched in step 1;
        otherwise refused (`sign_up_closed`);
    5.  else admitted.
    Verified SSO-domain people are never blocked by lists (their organization's policy rules them).
*   **Where (D12).** Every creation passes through `SignupRuleStore::admit` and
    `UserStore::create_admitted`. The production sites, re-checked against the tree on 30 Oct 2026:
    `otp.rs:614`, `phone.rs:360`, `register.rs:112`, `register_email.rs:455`, `login.rs:2292` (the LDAP
    sign-in; the person has proved a directory credential, so a refusal is `sign_up_closed` and not a
    quiet no-send), `email_otp.rs:703`, `health_otp.rs:734`, `upstream.rs:550`, `magic_link.rs:347` and
    the admin create route `admin_users.rs:505` (which skips rules 2 to 5, records that an admin created
    it, and uses `admit_admin(actor)`). `sso_flow.rs:521` (an organization's own JIT, `create_in` inside a
    transaction) is exempt through `Admitted::exempt("organization governs its own accounts")`: the
    organization governs those accounts. Not creation sites: `jit.rs` (`apply_jit_membership` only joins
    an existing user) and `organizations.rs::accept_invitation` (the person already exists). The social
    site left with Item 1. A test reads every non-test source file under `crates/*/src`, ignoring
    `*_tests.rs` files and code after `#[cfg(test)]`, and fails on any `User::new(` or
    `User::new_with_phone(` in a file that is not on an allowlist that names each site and its reason; it
    also fails on an allowlisted file that no longer calls `create_admitted` or `Admitted::exempt`.
*   **Existing people are not touched.** Rules apply at creation only (Clerk's applies to sign-ups too).
*   **No enumeration.** `identify` already answers the same for an unknown identifier. In a closed
    policy every sign-up start answers the same body and status for an identifier that `admit` would
    refuse **and** that has no account, and sends nothing: `/otp/send`, `/phone/otp/request`,
    `/email/otp/send`, `/magic-link/send`, `/register/email/start` (a code start) and `/register` (which
    already answers a duplicate like a new account, `register.rs:112-135`; it creates nothing). Verify
    answers "code not valid". The skipped send is replaced by a delay
    drawn from the recent send latency, so timing differs little (approximate; a residual, T9). The
    page says, to everyone, above the form, when the app is `restricted`: "Sign-in to this app is by
    invitation." (The public sign-in experience gains `sign_up: {mode}` for `?client_id=`, F8.) A test
    lists every start endpoint (a router walk over routes that end in an account creation) so a new one
    is not forgotten.
*   **Disposable list.** A committed text file and a script that refreshes it from a public list; the
    licence of the chosen list is checked in the commit and named in `THIRD_PARTY_LICENSES.md`. A domain
    on the list is matched as a whole domain or a subdomain.
*   **Console.** A "Sign-up rules" page under Security: per-app mode and the disposable switch, the list
    editor (add, remove, paste many, search), and a dry-run counter, "this would refuse N of the last 30
    days' sign-ups", before a switch to `restricted` is saved. Writes need the
    `SignInExperienceChange` step-up (a new `SignUpRulesChange` purpose, so the proof says what it
    was for). Every purpose string is added to `mobile_auth::valid_step_up_purpose`
    (`mobile_auth.rs:141`; SR3 lists the wire string `sign_up_rules_change`) and, because it is a console
    purpose, to `ConsolePurpose::ALL` (a `[_; 24]` in `console_guard.rs:211`, now 25).

**Data model.** `<n3>_signup_rules.sql` (types and constraints in full):

```text
signup_policies
  id UUID PRIMARY KEY,
  client_id TEXT REFERENCES oauth_clients(id) ON DELETE CASCADE,    -- NULL = the default row
  mode TEXT NOT NULL DEFAULT 'open' CHECK (mode IN ('open','restricted')),
  block_disposable BOOLEAN NOT NULL DEFAULT FALSE,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_by UUID REFERENCES users(id) ON DELETE SET NULL
  UNIQUE INDEX (client_id) WHERE client_id IS NOT NULL
  UNIQUE INDEX ((TRUE)) WHERE client_id IS NULL                     -- exactly one default row
signup_list_entries
  id UUID PRIMARY KEY,
  policy_id UUID NOT NULL REFERENCES signup_policies(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('email','email_domain','phone')),
  action TEXT NOT NULL CHECK (action IN ('allow','block')),
  value TEXT NOT NULL CHECK (char_length(value) BETWEEN 1 AND 320),
  created_by UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (policy_id, kind, value)
```

Seed: the default row, `open`, disposable off. The `created_by` and `updated_by` columns are
`ON DELETE SET NULL` because migration 059 exists for exactly this reason (a plain foreign key to
`users` made `DELETE /admin/users/:id` fail); `user_delete_foreign_keys.rs` gains a case for each new
table that points at `users` (this one, Item 7's two, `image_assets`, `passkey_prompt_state` and
`oidc_sessions`).

**Routes.** `GET /admin/signup-rules`, `PUT /admin/signup-rules/:client_id` (mode, switch),
`POST|DELETE /admin/signup-rules/:client_id/entries`, `GET /admin/signup-rules/:client_id/dry-run`:
admin routes behind `admin_middleware`, audit keys `SignInExperience.SignUpRules.Updated`, `.EntryAdded`,
`.EntryRemoved` (event-only keys: added to `audit::key::EVENT_ONLY` (`audit.rs:460`) and to
`webhook::UNMAPPED_AUDIT_KEYS` (`webhook.rs:272`, test `:659`), as Wave 4 lists them). Public: `GET /sign-in-experience?client_id=`.

**Tests that fail first.** `restricted_app_refuses_new_phone_with_no_invitation` (today: creates);
`invited_identifier_admitted`; `allow_beats_block`; `block_catches_plus_tag`; `wildcard_matches_label_only`;
`gmail_dots_are_not_folded` (documents the limit); `disposable_domain_refused_when_on`;
`unicode_domain_entry_rejected`; `existing_account_unaffected_by_restricted`;
`closed_start_answers_identically_for_unknown_and_for_refused` (and for a known account);
`every_creation_site_holds_an_admitted_proof` (the allowlist test; fails on a new site, and on a stale allowlist entry);
`closed_register_and_register_email_start_answer_like_open`; `sso_domain_person_never_blocked`;
`health_sign_up_unchanged_with_default_policy` (‡ characterization on `health_otp`).

### Item 7. Email and SMS templates, editable, with a preview

**Problem.** Section "The Problem", 7.

**Design.**

*   **Refactor first (TP1).** Today's `EmailTemplate` has no slot structure: the Rust "layout" is only an
    outer shell with `<h1>Treato ID</h1>` and a footer (`crates/common/src/email.rs:649-665`), each body
    has its own wording, there is no logo, and no shared security line. TP1 splits every variant into
    named slots (subject, heading, introduction, closing) around the fixed parts, with each template's
    current English text as its shipped default, and defines the shared security line once in the layout.
    `escape_html` is private (`email.rs:187`) and is not applied in `Verification`, `PasswordReset`,
    `LoginNotification` (whose `user_agent` an attacker controls), `Welcome` or `EmailOtp`
    (`email.rs:242-245, 473, 678`); TP1 escapes every interpolation of a person-supplied value and leads
    with the test `every_template_escapes_user_values`. `subject()` returns `&'static str` (`email.rs:203`)
    and changes to `String`.
*   **E-mail: slot overrides (D13).** Each `EmailTemplate` variant keeps its Rust layout (logo, code or
    button, footer, the fixed security line "If you did not ask for this, you can ignore this message").
    Four slots are text and can be overridden per template and per locale: `subject` (120 characters),
    `heading` (80), `intro` (600), `closing` (300). A slot may use `{{variable}}` from a closed list
    that the template offers (`app_name`, `user_name`, `org_name`, `inviter_name`, `expires_in`; each
    template lists which it has). Saving checks: only listed variables; no `://` or `www.`; no newline in
    `subject` or `heading`; no zero-width or bidirectional control characters; length. Values are
    escaped with the existing `escape_html` at render time, so a person's name cannot carry markup.
    The code, the link and the security line are never slots.
*   **Locked templates.** The erasure notice, the account-deletion notice, the SSO change request and
    the security notice carry text that DPDP Rule 7 and Rule 8 and the SSO approval design depend on
    (`docs/compliance/obligations.md` §1); they ship translated and cannot be overridden. The
    console shows them read-only.
*   **Resolution.** Runs in `EmailService::send` (`crates/auth/src/email.rs:65-97`), which has no storage
    handle today: it gains an `OverrideSource` trait object, set at boot from the storage-backed
    implementation in the api crate, with a 60-second in-process cache (cleared by the writing instance;
    other instances see an edit within a minute). For a send: the override row for `(template, locale)` if enabled, else the shipped
    copy for `(template, locale)`, else the shipped English. A row with `enabled = false` is ignored
    (a way to switch an edit off without losing it). Reverting is deleting the row.
*   **Preview.** `POST /admin/message-templates/email/:key/:locale/preview` takes optional unsaved slots,
    renders the real HTML and text with sample values and answers `{subject, html, text}`. The console
    shows the HTML in `<iframe sandbox="" srcdoc>` (no scripts, no forms, no same-origin), and the text
    beside it. "Send a test to me" sends to the admin's own verified address, limited to 5 an hour.
*   **SMS: a catalogue (D14, Q5).** A row per `(key, locale)` records what the founder registered
    under DLT: header, DLT template id, the registered text with its `{#var#}` placeholders, the
    variables with a maximum length (30 characters per the vendor guidance read; the console shows the
    figure, and the check is a warning, not a block, because operators differ), a status
    (`registered`, `pending`, `retired`) and the provider's name for it. The console lists them and
    previews a text with sample values, with the length and the segment count (160 characters in the GSM
    alphabet, 70 in Unicode, which matters for Hindi, Tamil, Telugu and Bengali). Nothing reads these
    rows to send a message. DLT's newer typed placeholders (`{#numeric#}`, `{#alphanumeric#}`) are
    reported by one vendor article and not confirmed against TRAI; the row stores the registered text
    verbatim and does not parse placeholders beyond finding them.
*   **Who.** Platform Owner, step-up `TemplateChange` for every write, audited with the previous slots
    (at most 4 KB) so an edit can be undone by hand.

**Data model.** `<n5>_message_templates.sql`:
`email_template_overrides(template_key TEXT NOT NULL, locale TEXT NOT NULL CHECK (locale IN ('en','hi','te','ta','bn','kn')), slots
JSONB NOT NULL, enabled BOOLEAN NOT NULL DEFAULT TRUE, version INT NOT NULL DEFAULT 1, updated_by UUID
REFERENCES users(id) ON DELETE SET NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY
(template_key, locale))` and `sms_templates(key TEXT NOT NULL, locale TEXT NOT NULL CHECK (same list),
header TEXT, dlt_template_id TEXT, registered_text TEXT, variables JSONB NOT NULL DEFAULT '[]', status
TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('registered','pending','retired')), updated_by UUID
REFERENCES users(id) ON DELETE SET NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY
(key, locale))`. The `ON DELETE SET NULL` follows migration 059 (see Item 6). No row is seeded.

**Routes.** All behind `admin_middleware`: `GET /admin/message-templates` (every key, locale, locked
flag, whether overridden, variables), `GET|PUT|DELETE /admin/message-templates/email/:key/:locale`
(`PUT` with `If-Match: version`; `412` on a stale write), the preview route above, `POST
.../test`, `GET|PUT /admin/message-templates/sms/:key/:locale`. Audit keys `SignInExperience.MessageTemplate.Updated`,
`.Reverted`, `.TestSent` (the `SignInExperience.*` family, `audit.rs:282`; event-only, added to `EVENT_ONLY` and
`UNMAPPED_AUDIT_KEYS` as above). The step-up purpose is `console_template_change`
(`ConsolePurpose::TemplateChange`, `valid_step_up_purpose`, `ConsolePurpose::ALL`).

**UI.** Console page "Messages" (soft kit): a list by template with a language select; an editor of the
four slots with the variable chips; preview and test; "Revert to shipped". An "SMS" tab with the
catalogue (read-only except the founder's registration fields).

**Tests that fail first.** `every_template_escapes_user_values` (fails today: `LoginNotification` `user_agent`); `override_changes_subject_and_heading_only` (the layout, code, link and
security line are unchanged); `unknown_variable_rejected`; `url_in_slot_rejected`;
`newline_in_subject_rejected`; `bidi_control_rejected`; `locked_template_cannot_be_overridden`;
`name_with_markup_is_escaped_in_override`; `disabled_override_is_ignored`; `revert_restores_shipped`;
`stale_version_is_412`; `put_needs_step_up_and_owner`; `preview_does_not_save`; `test_send_goes_to_the_
admins_own_address_and_is_rate_limited`; `sms_row_is_never_read_by_a_sender` (a grep test: nothing under
`crates/auth/src/sms.rs` or `message_central.rs` reads `sms_templates`); `segment_count_for_unicode_text`.
Web: iframe has `sandbox=""` and no `allow-*`.

### Item 8. Branding per app and per organization

**Problem.** Section "The Problem", 8.

**Design (D15, D16).**

*   **The document.** `{logo_asset: uuid|null, accent: "#RRGGBB"|null, login_message: string|null}`,
    parsed by a typed struct that ignores unknown keys. The logo is an uploaded asset (Item 9's image
    path), never an external URL on the hosted login. The accent colours the primary button fill and the
    focus ring and nothing else; link and text colours stay the website tokens. Button text is white or
    black, whichever has the higher contrast with the accent; if neither reaches 4.5:1, the write is
    refused and the answer names the ratio. `login_message`: plain text, up to 140 characters, no `://`
    or `www.`, no control or bidirectional characters, shown under the heading. Display name is never
    branding: it is the client's `name` or the organization's `name`.
*   **Where it applies.** Client branding on every hosted page for that client. Organization branding
    only on pages that are about that organization: the SSO start and landing pages (`/sign-in/sso`),
    the invitation page, and the organization's own account pages. Order: organization (when the flow is
    organization-scoped), then client, then Treato's own. The card reads "Sign in to <name>" with the
    logo and, always, "Treato ID" in the card's footer line, so a hospital's logo never replaces who is
    asking. Clinic clients keep the approved pitch and pixel clinic; branding changes only the logo
    slot, the button fill, the focus ring and the message.
*   **One public read.** `GET /branding?client_id=&org_slug=` answers `{name, logo_url, accent,
    login_message}` (the merged result) with `Cache-Control: public, max-age=300`. An unknown or
    archived organization answers as having none. The existing `GET /clients/:id/branding` keeps its
    shape for the consent page and the apps (so the consent page is a second reader of it, not only
    `name`), with `custom_css_url` always `null` and the colour fields filled from the new document.
*   **Legacy fields.** The migration copies a valid `primary_color` into `accent`, a trimmed
    `login_message` into the document, and sets `custom_css_url` to null. `logo_url` is not imported
    (D15: the server does not fetch URLs): the column stays, `GET /clients/:id/branding` keeps serving it
    (the consent page, `ConsentPage.tsx:70`, and apps read it), and the hosted login ignores it. In the
    console the free-text "Logo URL" field (`Applications.tsx:22-53`) is replaced by the upload control; a
    stored legacy value is shown read-only with "Clear". `background_color`,
    `accent_color` and `favicon_url` columns stay in the table and are no longer served (the page is
    light and fixed by design).
*   **Preview.** The console's branding editor renders a `HostedPreview` component: the real
    `SignInFrame` and the login card with the draft values, at 360 and 1280 px, with no network call
    and no stored change. It is the same components as the hosted page, so what is previewed is what is
    shown.
*   **Who.** Client branding: platform admin, step-up `ClientChange`. Organization branding: an owner or
    admin holding `org:settings:write` directly (not inherited), step-up `org_branding_change`; platform
    admin may clear it (Q6). A bound session is `Refuse`.
*   **Custom domains** come later (P4); the document has no field for one.

**Data model.** `<n6>_client_branding.sql`: `ALTER TABLE oauth_clients ADD COLUMN branding JSONB NOT
NULL DEFAULT '{}'` and the data step above. `organizations.branding` already exists (migration 026) and
gains write validation; the typed document ignores unknown keys, so existing values written by
child-organization creation (`{"color": ...}`, `organizations.rs:503-545`) stay valid. The new
`SignInExperience` fields are `#[serde(default)]` and the seed test at `sign_in_experience.rs:346` is updated. Images are in `image_assets` (Item 9, migration `<n2>`). Audit keys `Application.Branding.Updated` and `Organization.Branding.Updated` (event-only). Org step-up `org_branding_change` is added to `valid_step_up_purpose` (`mobile_auth.rs:141`).

**Routes.** `GET /branding` (public); `PUT /clients/:id/branding` (admin, `ClientChange`); `PUT
/organizations/:org_id/branding` (protected, `Refuse` policy); logo upload `PUT
/clients/:id/branding/logo` and `PUT /organizations/:org_id/branding/logo`; `DELETE` of each.

**Tests that fail first.** `custom_css_url_is_never_served` (fails today: `branding.rs` serves it);
`low_contrast_accent_refused_with_ratio`; `branding_doc_ignores_unknown_keys`;
`login_message_with_url_refused`; `org_branding_only_on_org_flows`; `archived_org_has_no_branding`;
`org_owner_needs_step_up_and_direct_scope`; `bound_session_refused`; `migration_copies_valid_colour_and_
drops_css`; `public_branding_cached`; web: the hosted page shows the logo and "Treato ID" attribution and
no external image; `HostedPreview` equals the page for the same document (a render comparison); a
clinic client keeps the pitch.

### Item 9. Complete account pages

**9a. Avatar.** `PUT /profile/avatar` takes the raw bytes (JPEG, PNG or WebP by magic bytes, at most
4 MB, at most 8,000 by 8,000 pixels before decode) and `DELETE /profile/avatar`. The server decodes on a
blocking task behind a two-slot semaphore with an allocation limit, crops to a square from the centre
(the page offers a crop before upload), scales to 256 by 256, flattens transparency on white and encodes
JPEG; EXIF and any trailing data are gone because the file is new. The row goes to `image_assets` and
`users.avatar_url` becomes `{issuer}/media/<id>/<hash8>`; the `picture` claim and `userinfo` already
read that field. Erasure deletes the asset: `image_assets` (by `owner_user_id`) is added to
`ERASED_TABLES` (F10), because the user row stays as a tombstone for a year. The CSP is
`img-src 'self' data: https://api.qrserver.com` (`security_headers.rs:17`), so an external `avatar_url`
(an old Google picture on an account that signed in that way) does not render on the account pages; they
show the initials until the person uploads one, and the `picture` claim is unchanged. Audit `User.Avatar.Changed` (the key exists, `audit.rs:322`). Route policy `Refuse`.

**9b. Add and verify a phone.** A "Mobile number" section on the Login methods page (`Credentials.tsx`):
the picker (Item 5), `POST /phone/attach/send` with the re-authentication proof the server asks for (the
existing `reauth` flow the e-mail change page already drives), then the code to `/phone/attach/verify`.
The server keeps every rule of `phone_attach.rs` (F5) and gains the `phone_countries` check. The page
shows verified or not, and "Change". Copy for the fixed refusal is the existing one (it must not say
which cause).

**9c. Rename a passkey.** `PUT /2fa/passkeys/:id` `{name}`: trimmed, Unicode NFC, 1 to 60 characters, no
control or bidirectional characters, owner checked inside the SQL `UPDATE ... WHERE id AND user_id`;
`404` for another person's id. No step-up (cosmetic). Audit `User.Passkey.Renamed` (the `User.*` naming rule, `audit.rs:312-313`; event-only). Route policy `Refuse`. The
page renames in place in the Security list (`MySecurity.tsx`) and renders names as text.

**9d. Organization Profile and Domains tabs.** Profile (`OrgProfileTab.tsx`) gains the branding editor of
Item 8 and its preview. A new Domains tab lists `GET /organizations/:org_id/domains`, adds a domain with
the DNS instructions the server already generates (`treato_auth_core::domain_verification::instructions`, imported as `domain_instructions` in `sso.rs:14`), verifies it, and removes it:
`DELETE /organizations/:org_id/domains/:domain_id`, `require_domain_admin`, step-up `org_domain_remove` (added to `valid_step_up_purpose`),
refused with `409 domain_in_use` while a live SSO connection, an enforced-domain policy
(`enterprise-sso-scim.md` B5a, if built) or auto-join uses it (one storage method, `domain_in_use`, that
names the cause). Removing a verified domain means its people stop being governed by the organization's
sign-in policy; the dialog says so, with the count of members on that domain. Periodic re-check and
"suggest joining" are the separate items in `docs/PARITY_PLAN.md` "Added to the list" and are not here.
Route policy: `Refuse` for a bound session.

**9e. Privacy: consents and rights requests.** A page `/account/privacy` with two sections.
*Consents:* each purpose from `GET /account/consents` with state, notice version, language and date;
withdraw (`DELETE /account/consents/:purpose`) and grant (`POST`); pending notices from `GET
/account/legal/pending` are shown at the top. *Requests:* a form per kind (`access`, `correction`,
`erasure`, `grievance`, `nomination`) posting to `POST /account/rights-requests`; `access` shows the
export the server returns at once; `erasure` links to the deletion page (deletion itself is in
backendgo, as `DeleteAccount.tsx` explains); the list shows status and the due date (the server sets 90
days, Rule 14). Withdrawal wording is as easy as grant, as Rule 3 asks. The page names the grievance
contact the founder supplies (a founder action; until then the page shows the support address only).
No server change.

**Data model.** `<n2>_image_assets.sql`: `image_assets(id UUID PK, kind TEXT NOT NULL CHECK (kind IN
('avatar','client_logo','org_logo')), owner_user_id UUID NULL REFERENCES users(id) ON DELETE CASCADE,
owner_client_id TEXT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE, owner_org_id UUID NULL
REFERENCES organizations(id), sha256 BYTEA NOT NULL, content_type TEXT NOT NULL, bytes BYTEA NOT NULL
CHECK (octet_length(bytes) <= 262144), width INT NOT NULL, height INT NOT NULL, created_at TIMESTAMPTZ
NOT NULL DEFAULT now(), created_by UUID REFERENCES users(id) ON DELETE SET NULL)` with a check that
exactly one owner column is set and that `kind` matches it. Other items add no table for Item 9.

**Routes (new).** `PUT|DELETE /profile/avatar`; `GET /media/:id/:hash` (public, immutable, `nosniff`,
fixed `image/jpeg` or `image/png`); `PUT /2fa/passkeys/:id`; `DELETE /organizations/:org_id/domains/:domain_id`;
`PUT /profile` gains `locale`.

**Tests that fail first.** `avatar_rejects_non_image_by_magic_bytes`; `avatar_oversize_dimensions_refused_
before_decode`; `avatar_is_reencoded_and_exif_is_gone`; `avatar_updates_picture_claim`;
`erasure_removes_oidc_rows_avatar_and_prompt_state` (one test through `ERASED_TABLES`, with the user row still present); `asset_served_with_nosniff_and_year_cache`;
`asset_wrong_hash_404`; `media_prefix_does_not_collide_with_vite_assets`; `rename_passkey_owner_only` (404 for another account's id);
`rename_rejects_control_and_bidi_chars`; `rename_audited`; `domain_remove_refused_when_sso_uses_it`;
`domain_remove_needs_step_up_and_admin`; `user_delete_foreign_keys_cover_the_new_tables`; `bound_session_refused_on_new_routes`. Web: the phone section
calls attach with the proof and shows the fixed refusal text unchanged; the privacy page withdraws a
consent and files each kind of request; the Domains tab shows DNS instructions and the in-use refusal;
screens recorded in the T3 pane per `docs/PARITY_PLAN.md` ("Live check of every screen").

### Data model and migrations (summary)

| Placeholder | File | Adds | Item |
|---|---|---|---|
| `<n1>` | `<n1>_oidc_sessions.sql` | `oidc_sessions`; `sessions.oidc_session_id`; `authorization_codes.oidc_session_id`; `oauth_clients.oidc_session`, `post_logout_redirect_uris`; seed row for the retention class `oidc_sessions_ended` (30 days) | 2 |
| `<n2>` | `<n2>_image_assets.sql` | `image_assets` | 8, 9 |
| `<n3>` | `<n3>_signup_rules.sql` | `signup_policies`, `signup_list_entries` | 6 |
| `<n4>` | `<n4>_user_locale.sql` | `users.locale` | 5 |
| `<n5>` | `<n5>_message_templates.sql` | `email_template_overrides`, `sms_templates` | 7 |
| `<n6>` | `<n6>_client_branding.sql` | `oauth_clients.branding`, legacy copy | 8 |
| `<n7>` | `<n7>_passkey_prompt_state.sql` | `passkey_prompt_state` | 4 |

All are additive. Numbers are assigned at commit time above the highest on local and on `origin/main`;
the order in the table is not the order of application. `crates/storage/tests/upgrade_from_deployed.rs`
applies every file over a copy of the deployed schema and must keep passing. Item 1 has no migration (it is a
server rule; `social_accounts` is left as it is). Sign-in experience JSON gains `phone_countries` and
`oidc_session`; no migration for those. The 075 above is today's highest on local `main`; the table
numbers are placeholders.

## Alternatives Considered

### A: Let the OIDC session be the console cookie (`SameSite=Lax`, one cookie)
*   **Pros**: one session, one sign-out, and the account pages would join the apps for free.
*   **Cons**: relaxes `Strict` on the cookie that carries console power; a cross-site navigation would
    then carry it to every route that reads it. It reverses the Wave 2 repair finding 2 (any web session
    from any app becoming a console cookie).
*   **Reason for Rejection**: console access is the thing the founder most needs not to leak. Two
    cookies cost an extra row and a sentence in the UI; one cookie costs a re-audit of every console
    route.

### B: Store the OIDC session as a `sessions` row with a `kind` column
*   **Pros**: listing, revoke-all and the deadlines apply for free.
*   **Cons**: `sessions` carries refresh-token families, per-app limits and the console conversion rule
    (`client_id`), and every reader would have to filter on `kind`. A missed filter turns an OIDC row
    into a refresh-capable session.
*   **Reason for Rejection**: a new table is a dozen columns and cannot be confused with a session that
    has a refresh token.

### C: Silent sign-in in a hidden iframe (`prompt=none`, `check_session_iframe`)
*   **Pros**: single-page apps get a new token without leaving the page.
*   **Cons**: a `Lax` cookie is not sent in a cross-site iframe, and browsers are removing third-party
    cookies; the hosted CSP is `frame-ancestors 'none'` on purpose.
*   **Reason for Rejection**: the apps use refresh tokens and a top-level redirect. `prompt=none` is
    supported as a top-level redirect that answers with an error redirect, which is what the
    specification describes for a client that wants to check.

### D, E: (removed) Hosted Google and Apple sign-in

Revision 1 weighed two ways to put Google and Apple on the hosted page. The founder cut social sign-in
(30 Oct 2026), so neither is built and their reasoning is deleted with Item 1.

### F: Full e-mail editing (a WYSIWYG editor and Handlebars, as Clerk has)
*   **Pros**: any layout; copy-paste from Clerk.
*   **Cons**: HTML and a template language in a console that sends mail as Treato; escaping bugs become
    phishing; the preview cannot catch a layout that breaks in one mail client.
*   **Reason for Rejection**: D13. Four text slots cover the words people actually change.

### G: An editable SMS template now
*   **Pros**: parity on paper with the plan's wording.
*   **Cons**: Message Central chooses the text, DLT blocks any text that does not match a registered
    template, and Clerk itself does not allow SMS wording edits.
*   **Reason for Rejection**: a control that changes nothing is worse than none. The catalogue records
    what is registered and prepares for a Treato-composed SMS.

### H: Custom CSS, favicon and fonts for branding (WorkOS)
*   **Pros**: complete visual control for a customer.
*   **Cons**: arbitrary styling on the trust surface (it can hide the real button or the domain line);
    WorkOS limits it to its own pages but does not review it; the frame is a founder-approved design.
*   **Reason for Rejection**: D15. A logo, one colour and one line of text cover what a clinic wants,
    and cannot make the page lie.

### I: `i18next` and `react-i18next`, or a hand-written `t()`
*   **Pros**: i18next has plugins and a large user base; a hand-written one is a few lines.
*   **Cons**: i18next's plural and interpolation formats are its own, so translators' tools need
    adapters, and the runtime is larger; a hand-written one needs plurals, which differ in the four
    scripts, and lacks missing-id tests.
*   **Reason for Rejection**: ICU with `intl-messageformat` is the format translation tools expect, adds
    the one function that is hard to write, and leaves the rest to the browser's `Intl`.

### J: Object storage (R2 or S3) for images
*   **Pros**: no bytes in Postgres.
*   **Cons**: a new credential, a new failure mode and a new deletion path under DPDP erasure, for
    files of about 20 KB.
*   **Reason for Rejection**: not worth the infrastructure at this size. Revisit above 50,000 assets, or
    when custom domains need a CDN.

### K: Passkey-offer state in `localStorage` only
*   **Pros**: no server state.
*   **Cons**: it is what the code comment already says ("client tracks show count locally"); nothing
    counts, and a shared front-desk browser clears it.
*   **Reason for Rejection**: D17. The cost is one small table.

### L: One global sign-up policy
*   **Pros**: simpler.
*   **Cons**: staff and advertiser apps need to be closed while the patient app is open.
*   **Reason for Rejection**: per-app rows with a default row cost almost nothing more.

### M: Enforce sign-up rules at the start endpoints and `identify` only
*   **Pros**: refuses before sending a code.
*   **Cons**: upstream, SSO, magic-link, admin and Health creation do not pass through them; and
    `identify` must not reveal anything.
*   **Reason for Rejection**: the creation site is the only place every path meets (D12); the start
    endpoints add the quiet no-send on top.

### N: Back-channel logout now
*   **Pros**: other apps learn of a sign-out at once.
*   **Cons**: needs a registered endpoint per client, signed logout tokens, retries and a failure view,
    which is the webhook machinery again.
*   **Reason for Rejection**: deferred. Refresh tokens are revoked at `end_session`, so the exposure is
    one access token's life (15 minutes).

## Threats and Mitigations

| # | Threat | Mitigation | Test |
|---|---|---|---|
| T1 | The OIDC cookie reaches console power | Separate cookie and table (D1); no route behind `auth_middleware` or `admin_middleware` reads it; no `Claims` built from it | Router walk: the cookie alone gets 401 or 403 on every protected, admin and service route; `POST /web/session` still refuses client sessions |
| T2 | A site forces a silent sign-in to its own app (login CSRF on `/authorize`) | The code goes only to a registered `redirect_uri` of an opted-in client; PKCE binds it to the app's own verifier; a third-party client needs consent, which the cookie cannot give | Unregistered redirect refused; a third-party client without consent is not silent |
| T3 | A shared front-desk computer keeps a doctor signed in | Browser-session cookie, 8 hours idle and 24 absolute (Q1), `end_session`, `max_age` and `prompt=login` available to apps, a sign-out row in Sessions | Expiry tests; `max_age` shows the login |
| T4 | A bound (hospital) session reaches another app silently | Never creates or reads an OIDC session (D4) | `bound_session_creates_no_oidc_session` |
| T5 | An impersonation becomes a standing browser login | Refused at creation (D4) | `impersonation_token_creates_none` |
| T6 | Health is signed in by a cookie or ends with another app's logout | Flag false and refused in code; Health sessions carry no `oidc_session_id`; `sid` added only for flagged clients | `health_*` characterization tests |
| T7 | `end_session` used to log a person out from another site (denial of service) | A valid hint is needed to act without a click; otherwise a confirmation page with a same-origin `POST` | `end_session_without_hint_shows_confirmation_and_ends_nothing` |
| T8 | An unregistered `post_logout_redirect_uri` is an open redirect | Exact match against the client's registered list; no redirect without a valid hint | `end_session_unregistered_redirect_never_redirects` |
| T9 | Sign-up rules reveal whether an identifier has an account | Same body and status for refused-and-unknown and for known; no send; delay drawn from recent latency; notice about the app's mode shown to everyone | `closed_start_answers_identically_...`; residual: timing is approximate, and the start endpoints keep their captcha and rate limits (Wave 6) |
| T10 | A rule is skipped at a creation site added later | An `Admitted` proof is needed to store a user, and an allowlist test over every file that builds a `User` (D12) | `every_creation_site_holds_an_admitted_proof` |
| T11 | An allow entry is used to bypass a block | Allow wins by design (Clerk's rule); only platform admins edit; every edit audited with step-up | Entry audit test |
| T12 | *(Removed with Item 1: pre-hijack by an unverified local account.)* | Social sign-in is off | `social_routes_answer_410_with_code` |
| T13 | *(Removed with Item 1: login CSRF on the social callback.)* | Social callbacks answer 410 | same test |
| T14 | *(Removed with Item 1: the social handoff.)* | No handoff is built | n/a |
| T15 | *(Removed with Item 1: link and unlink of a provider.)* | The routes answer 410 | same test |
| T16 | *(Removed with Item 1: Apple relay duplicates.)* | n/a | n/a |
| T17 | A template edit turns Treato's mail into a phishing mail | No HTML, no URL, closed variables, fixed security line and code and link outside slots, Owner and step-up, audit with previous text, revert | Slot validation tests; locked set |
| T18 | A preview executes script | `<iframe sandbox="">` and `srcdoc`, CSP unchanged | Web test on the attribute |
| T19 | A hospital's branding impersonates another hospital or Treato | Name from the record, "Treato ID" always shown, step-up, audit, platform admin can clear, accent only (no page colours) | Attribution test |
| T20 | A hostile image (decompression bomb, polyglot, EXIF location) | Magic bytes, dimensions before decode, allocation limit, blocking task with a two-slot semaphore, re-encode, size cap in SQL, `nosniff`, fixed content type | Bomb, polyglot and EXIF tests |
| T21 | `login_message` carries a link or a script | Plain text, no `://` or `www.`, escaped as text | Refusal test |
| T22 | A wrong translation changes the meaning of a security step | Native review before a locale is enabled (Q2), enabled list in code, English fallback | Catalog equality tests; the review is a human gate |
| T23 | ICU messages are used to inject markup | Messages are text; the page never uses `dangerouslySetInnerHTML` for a message; parameters are strings | Lint test |
| T24 | A country list invites SMS pumping | `phone_countries` default India only; per-country send caps when added (Q3); existing 5 sends per 10 minutes per user; Wave 6 captcha | Country refusal and cap tests |
| T25 | `login_hint` leaks a phone or address through logs or Referer | Removed from the address bar after read; not echoed by the server | Web test |
| T26 | A passkey offer becomes a nag | Server-side count, 14 days, opt-out, three shows | State tests |
| T27 | A renamed passkey carries markup or lookalike text | Length, NFC, no control or bidi characters, shown as text | Rename tests |
| T28 | OIDC rows keep IP and device longer than needed (DPDP) | Retention class `oidc_sessions_ended`: ended rows deleted after 30 days; erasure deletes them through `ERASED_TABLES` (the user row stays as a tombstone for a year, F10, so a cascade alone is not erasure) | Retention test; `erasure_removes_oidc_rows_avatar_and_prompt_state` |
| T29 | `prompt=none` or `max_age` is abused to probe a session's existence | The answer is the standard `login_required` redirect to the app's own registered address, which already knows whether it holds a code | Redirect-only test |
| T30 | Cookie size or count breaks apps | One new cookie, 43 characters of value | Documented |
| T31 | A page on another site plants an OIDC session (fixation) or forces a login | Cookie set only after `origin_allows` on `POST /authorize` (D20); a cross-site `GET /oidc-session` or `POST` is refused | `cross_origin_post_authorize_sets_no_cookie` |
| T32 | A stale app calls a removed social route and reads HTML or a token | `410 social_sign_in_removed` on every `/social/*` route (Item 1) | `social_routes_answer_410_with_code` |
| T33 | An email template reflects markup from a person-supplied value (user agent, name) | Every interpolation escaped; slot values escaped at render (Item 7) | `every_template_escapes_user_values` |

Security review for each commit follows `.claude/skills/security-review/SKILL.md`; the commit body says
"Security review: pass" or names the failing line.

## Non-Functional Requirements

*   **Privacy and DPDP.** An OIDC row holds an address and a device string (personal data): 30-day
    retention after end, deleted at erasure (`ERASED_TABLES`, not by the cascade a year later). Avatars are deleted at erasure (`ERASED_TABLES`); logos' owner rows are deleted with the
    client or organization. Notice translations are legal text and wait for review. Telugu, Hindi and
    the other strings are processed in the browser only; no string goes to a translation service at runtime.
*   **Performance.** `GET /authorize` adds one indexed lookup (`secret_hash`) and one user read when a
    cookie is present, and nothing when it is not. The public `GET /sign-in-experience?client_id=` and
    `GET /branding` answer with `Cache-Control` (60 and 300 seconds). The entry chunk may grow by at most
    8 KB gzipped for the translation layer and the picker; locale files and the country table load on
    demand.
*   **Accessibility.** Every new control keeps accessible names and the 56 px target; `lang` and `dir` are
    set; the picker is a labelled combobox with keyboard use; the contrast rule for branding is 4.5:1;
    errors are announced as today.
*   **Rollout and rollback.** No flags except those named. Order of enablement on DEV: the OIDC session on
    two first-party clients, then `treato-website` and clinic; a locale is added to the enabled list when
    reviewed; a country is added by the founder in the console. Rollback is a revert: migrations are
    additive; the OIDC cookie then names nothing (apps ask again); overrides and branding rows are
    ignored by old code. Nothing is pushed or deployed until the founder says the parity bar is met.

## Library choices

*   **Web:** `intl-messageformat` (FormatJS; the licence is checked in the commit and named in
    `THIRD_PARTY_LICENSES.md`). Nothing else: country names, plurals, dates and relative times use `Intl`.
*   **Server:** the `image` crate with only the `jpeg`, `png` and `webp` decoders and the JPEG and PNG
    encoders, for avatars and logos. No other new crate: cookies, hashing, `temp_data`, `UpstreamOidc` and
    the escape function exist. A one-line reason goes in `Cargo.toml`, and `cargo audit` runs with the
    commit.
*   **Data:** a committed disposable-domain list (licence named in the commit) and a committed
    dial-code and national-length table with the script that generates it.

## How this compares with Clerk and WorkOS

Read on 30 Oct 2026 through a summarising fetch tool. "Not found" means the page summary did not say.

| Area | Clerk | WorkOS AuthKit | This design |
|---|---|---|---|
| Social | Many providers (guide index only, not itemised) | Google, Microsoft, GitHub, Apple, GitLab, LinkedIn, Slack; provider email changes update a user linked to one provider | None: cut by founder decision, 30 Oct 2026 (hospital SSO and generic upstream OIDC stay) |
| Sign-in across apps | Multi-session page not read (404) | Sessions page does not cover cross-app; logout needs the `sid` from the access token and a `return_to` | OIDC session; `end_session` per OpenID RP-Initiated Logout 1.0 |
| `prompt`, `login_hint` | Not read | `login_hint`, `prompt`, `max_age`, `screen_hint` listed; `prompt` values not documented on the page | `prompt` (none, login, consent, select_account), `login_hint`, `max_age`, `acr_values`, `ui_locales` as Core says |
| Languages | 49 locale entries for components; Account Portal stays English; e-mail localization not stated; marked experimental | Content panel text not localized automatically; e-mail localization not found | `en`, `hi`, `te`, `ta`, `bn`, `kn`; hosted pages, account pages and the main e-mails |
| E-mail templates | WYSIWYG, Handlebars, From local part, Reply-To, preview, revert | Custom provider or domain; custom content by sending your own from events | Four text slots, closed variables, preview, revert |
| SMS templates | Not editable; send your own through a webhook | Not found | Read-only DLT catalogue and preview |
| Sign-up restrictions | Open, invite-only, waitlist; allowlist, blocklist, subaddress blocking, disposable blocking | Not found on the pages read | Open or restricted per app; allow and block lists; disposable blocking |
| Branding | Logo from application settings | Logo, icon, favicon, four colours in light and dark, custom CSS, Google Fonts, per environment | Logo, accent, message; per app and per organization; no CSS |
| Account UI | `<UserProfile />` (sections not itemised on the page read) | Not read | Avatar, phone, passkey names, privacy, organization profile and domains (no linked accounts) |

**What this leaves out that Clerk or WorkOS have:** waitlist mode; several accounts at once; social
sign-in providers; custom CSS, favicon, fonts and a dark theme for branding; custom
e-mail domains and an editable From or Reply-To; a visual e-mail editor and per-app templates; turning
off Treato's delivery and sending your own; back-channel logout; the Clerk component and AuthKit SDK
packages (that is W3 and W7, not this wave); custom domains per app (P4); an account page in the OIDC
session (Non-Goals). Clerk's and WorkOS's custom-claims and organization-switcher pieces belong to Wave 4
and Wave 3.

## Additional Resources

*   Repository: `docs/PARITY_PLAN.md` (Wave 5); `docs/designs/console-access.md`;
    `docs/designs/enterprise-sso-scim.md` (§A.1 handoffs, §A.5 bound sessions);
    `docs/designs/tokens-developers-wave4.md` (style, D5, router walk);
    `docs/designs/protection-wave6.md` (captcha and rate limits on start endpoints);
    `docs/designs/native-app-sign-in-handoff.md`; `docs/PASSKEY_AUTO_ENROLLMENT_PLAN.md`
    (superseded for the OTP path); `docs/compliance/obligations.md` §1 and §6.
*   Clerk, read 30 Oct 2026: [restricting access](https://clerk.com/docs/guides/secure/restricting-access),
    [email and SMS templates](https://clerk.com/docs/guides/customizing-clerk/email-sms-templates),
    [localization](https://clerk.com/docs/guides/customizing-clerk/localization),
    [social connections guide index](https://clerk.com/docs/guides/configure/auth-strategies/social-connections/overview),
    [UserProfile](https://clerk.com/docs/reference/components/user/user-profile) and
    [components overview](https://clerk.com/docs/reference/components/overview) (both index pages, no
    section list). The multi-session page returned 404.
*   WorkOS, read 30 Oct 2026: [AuthKit branding](https://workos.com/docs/authkit/branding),
    [sessions](https://workos.com/docs/authkit/sessions),
    [session reference](https://workos.com/docs/reference/authkit/session),
    [get authorization URL](https://workos.com/docs/reference/authkit/authentication/get-authorization-url),
    [social login](https://workos.com/docs/authkit/social-login),
    [email](https://workos.com/docs/authkit/email). The logout reference page was a redirect stub.
*   Standards: [OpenID Connect Core 1.0 §3.1.2.1](https://openid.net/specs/openid-connect-core-1_0.html)
    (prompt, login_hint, max_age, id_token_hint, ui_locales; read the first 100,000 of 285,816
    characters), [RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html).
*   Passkeys: [Chrome conditional create](https://developer.chrome.com/docs/identity/webauthn-conditional-create)
    (works only after a password; no upgrade from passwordless sign-ins; notice on success only).
*   India, secondary sources, to confirm against the primary text: DPDP notice language (English or an
    Eighth Schedule language;
    [Sansa Legal](https://www.sansalegal.com/post/how-to-draft-a-dpdp-notice-that-meets-rule-3-of-the-dpdp-rules-2025),
    [Certinal](https://www.certinal.com/blog/multilingual-consent-under-dpdp-act)); DLT template rules and
    the 30-character variable limit
    ([Fyno](https://fyno.io/docs/dlt-sms-templates),
    [Exotel](https://developer.exotel.com/docs/sms-support/dlt-template-registration),
    [Fast2SMS on typed variable tags](https://www.fast2sms.com/help/?p=16124), a vendor article, not TRAI).

### Future Improvements

*   **Account pages in the OIDC session**, by a "Continue as" step that mints a console cookie with the
    stored `amr` copied across, after its own review against `console-access.md`.
*   **Back-channel logout**, per-client logout endpoints with signed tokens.
*   **Per-hospital opt-in** for bound sessions to take part in the OIDC session.
*   **Third-party consent by OIDC session** (a `Credential::OidcSession` for `/authorize/consent`).
*   **A Treato-composed SMS**, which would make the SMS catalogue editable.
*   **Social sign-in**, only if the founder reverses the 30 Oct 2026 cut; it would need its own design (the revision 1 design is in git history at `b208a89`).
*   **Passkey names from the authenticator's AAGUID** ("iCloud Keychain", "Windows Hello").
*   **Urdu and other right-to-left locales; further Indian languages.**
*   **Waitlist mode and a "suggest joining" prompt** for organization domains.
*   **Custom domains** (P4) and a favicon for them.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

Rules for every commit: one task, `git add <exact paths>`, never push, gates in the order of the
`repo-workflow` skill (`cargo fmt`, `cargo clippy -D warnings`, `cargo test --workspace`, DB tests with
`TREATO_REQUIRE_DB=1` against a `treato_test_*` database through `~/.treato-auth-test-db.env`, `-j2`,
`npm run typecheck && npm test` for `web/`). Each commit's first test is written and seen failing before the
code. A row marked ‡ is a characterization test: it passes on the parent commit by design, is run there
first to prove it, and goes through a stable surface (HTTP through `test_support`). A test that cannot
compile on the parent counts as failing first. A commit's tests use only code from that commit and
earlier ones. Line hints are for `002aa9c` (revision 2 re-checked the ones it names against the working tree) and are re-grepped before the commit. A commit that adds a table holding personal data adds it to `ERASED_TABLES` (F10); a commit that adds an audit key adds it to `EVENT_ONLY` and `UNMAPPED_AUDIT_KEYS`; a commit that adds a step-up purpose adds its wire string to `mobile_auth::valid_step_up_purpose` (and `ConsolePurpose::ALL` for a `console_*` purpose). Every new protected
route is declared in `route_policy.rs` (`Refuse` unless this design says otherwise); admin routes sit behind
`admin_middleware`; new routes use `ApiError::coded`, and an existing route keeps its body shape (D10). Every UI commit reads `auth-ui`, runs
`npm run design:sync:check`, builds to a temp directory, and runs `scripts/shots.mjs` at 1280 and 768 px,
light and dark, and from LG1a on at 360 px in each enabled locale; new strings go in the catalog.

### Target commits

| Commit | What | Test that fails first | Files and line hints |
|---|---|---|---|
| **OS1** | Migration `<n1>` (with the retention seed row), `OidcSessionStore` (create, resolve, touch, end, end_all_for_user, end_replaced), cookie builders and reader for `__Host-treato_oidc` (`Lax`), retention class `oidc_sessions_ended`, `oidc_sessions` in `ERASED_TABLES` | storage: `resolve_refuses_ended_idle_and_absolute_expired`; `end_all_for_user_ends_every_row`; `secret_is_stored_hashed`; `retention_deletes_ended_rows_after_30_days`; `erasure_removes_oidc_rows`; cookie attribute pin `oidc_cookie_has_exactly_the_attributes_the_design_names` (the console cookie has the same test at `cookies.rs:56`) | `migrations/<n1>_oidc_sessions.sql`; new `crates/storage/src/oidc_sessions.rs`, `lib.rs`; `crates/storage/src/retention.rs` (`class::ALL`, `RetentionSchedule`, `from_config`, `from_policies`, `days`); `crates/api/src/handlers/retention_admin.rs` (~319); `crates/storage/src/erasure.rs` (`ERASED_TABLES`, proof counters); `crates/api/src/cookies.rs` (add after 49-58); `crates/storage/tests/{upgrade_from_deployed,user_delete_foreign_keys}.rs` |
| **OS2** | Create the row in `POST /authorize` and its alias (D3, D4, D20); `Set-Cookie`; `generate_auth_code` takes the stored assurance; code carries `oidc_session_id`; `/token` writes `sessions.oidc_session_id`; client flag in the clients API and storage | lead: `flagged_client_post_authorize_sets_oidc_cookie` (fails today); `cross_origin_post_authorize_sets_no_cookie`; `second_sign_in_replaces_row_and_ends_old`; `code_carries_original_amr_acr_auth_time` once per sign-in method; then ‡ `flag_off_client_never_creates_or_reads_cookie`, ‡ `bound_session_creates_no_oidc_session`, ‡ `impersonation_token_creates_none`, ‡ `health_never_creates_or_reads_cookie`, ‡ `health_authorize_and_token_unchanged` | `crates/api/src/handlers/authorize.rs` 307-560 (`authorize_with_token`; keep `_binding` at ~324), 578-609, 925-934; `crates/common/src/oauth.rs` (`AuthorizationCode`, `OAuthClient`); `crates/storage/src/{codes.rs,clients.rs}`; `handlers/token.rs` 440-500; `handlers/clients.rs` (create and update bodies) |
| **OS3** | `GET /authorize` (and `/oauth/authorize`) reads the row: prompt, `login_hint`, `max_age`, `acr_values`, `ui_locales` passthrough and PAR merge; `acr` order; error redirects with encoded state; `authorize_with_token`, `build_redirect` and `redirect_error` encode `state` | lead: `login_redirect_carries_prompt_acr_login_hint_max_age_ui_locales`, `second_client_gets_code_without_login_page`, `redirects_encode_state` (fail today); `prompt_none_*`; `prompt_login_*`; `max_age_*` (fresh session gets a code: fails today); `acr_order_baseline_mfa_strong`; `par_request_keeps_...`; `max_age_not_an_integer_is_an_error_redirect`; `suspended_user_session_refused` (live row); ‡ `third_party_without_consent_falls_back_to_login` | `handlers/authorize.rs` 32-91 (`AuthorizeRequest`, PAR), 186-262, 486, 539, 915-987; `crates/api/src/test_support.rs` (cookie helper; sets `x-test-raw`, see `console_cookie_shim` ~398) |
| **OS4** | Everything that revokes sessions ends OIDC rows, in the storage primitives; `DELETE /web/session` ends this browser's row and clears the cookie; `GET`/`DELETE /account/oidc-session`; route policy; audit keys `Session.Oidc.Reused`, `Session.Oidc.Ended` | `password_change_ends_oidc_sessions`; `revoke_all_ends_oidc_sessions`; `revoke_one_session_ends_its_oidc_row`; `sign_out_everywhere_keeps_the_callers_oidc_row`; `suspension_ends_them`; `web_session_delete_ends_this_browsers_oidc_row_but_not_the_reverse`; ‡ `oidc_cookie_alone_gets_401_on_every_protected_and_admin_route` (router walk, exact reader list); ‡ `console_cookie_conversion_still_refuses_client_sessions`; ‡ `bound_session_refused_on_oidc_session_routes` | `crates/storage/src/sessions.rs` (`delete_all_for_user` 618, `revoke_all_except` 768, single revoke; `convert_to_browser` ~392-434 untouched); `web_session.rs` 405-460; callers (no edit needed beyond tests): `account.rs:175`, `password.rs`, `password_reset.rs:164`, `password_change.rs`, `security.rs:222, 414, 721`, `admin.rs:255, 808`, `admin_users.rs:222`, `totp.rs:449`, `passkey.rs:411`, `recovery_ladder.rs:476`, `phone.rs:1088`; `routes.rs` 363-372; `route_policy.rs`; `crates/common/src/audit.rs` (`EVENT_ONLY`), `crates/common/src/webhook.rs` (`UNMAPPED_AUDIT_KEYS`) |
| **OS5** | `end_session` (GET and POST), `verify_id_token_hint`, ID token `sid` for flagged clients, `post_logout_redirect_uris`, discovery, confirmation and signed-out pages' API (`POST /end_session/confirm`) | `end_session_with_valid_hint_revokes_all_app_sessions`; `end_session_accepts_expired_hint`; `access_token_refused_as_id_token_hint`; `end_session_unregistered_redirect_never_redirects` (asserts the hosted signed-out page as `Location`); `end_session_without_hint_shows_confirmation_and_ends_nothing`; `end_session_hint_for_other_user_is_suspect`; `discovery_lists_end_session_endpoint`; ‡ `id_token_unchanged_for_clients_without_the_flag` | new `handlers/end_session.rs`; `crates/auth/src/jwt.rs` (~700-775 verify paths; test pattern `:1370-1402`); `crates/auth/src/keys.rs` (`sign_id_token` 179); `crates/common/src/oidc.rs` 5-28, 148-180 (`IdTokenClaims`); `handlers/token.rs` 573-590, 1013-1025; `handlers/device.rs` 362-412; `handlers/discovery.rs`; `routes.rs` 111-129; `crates/common/src/oauth.rs`; `handlers/clients.rs` |
| **OS6** | Hosted web: continue-as page, signed-out page, end-session confirmation, `login_hint` scrub, `flow` of the page reads `prompt`; Applications form (switch, redirect list); Sessions row | web: `continue_screen_posts_authorize_continue`; `confirmation_page_posts_same_origin`; `login_hint_removed_from_url`; `applications_form_saves_flag_and_uris`; `sessions_page_lists_oidc_row`; plus server `continue_endpoint_needs_same_origin_and_cookie` (route `POST /authorize/continue`, `GET /oidc-session`) | `web/src/pages/UniversalLogin.tsx` 93-101, 253-290; new `web/src/pages/auth/{ContinueAs,SignedOut,EndSession}.tsx`; `web/src/lib/oauth.ts` 20-70, 186-210; `web/src/App.tsx` 326-345; `web/src/pages/dashboard/Applications.tsx` 22-53; `web/src/pages/account/MySessions.tsx`; `handlers/end_session.rs`, `authorize.rs` (continue) |
| **PK1** | `<n7>`, state store, `GET`/`POST /passkey/prompt`, `passkey_prompt_state` in `ERASED_TABLES` | the state tests under Item 4 (including `erasure_removes_prompt_state`) | `migrations/<n7>_passkey_prompt_state.sql`; new `crates/storage/src/passkey_prompt.rs`; `crates/storage/src/erasure.rs`; `handlers/passkey_promote.rs`; `routes.rs` 372; `route_policy.rs` |
| **PK2** | `completeLogin` takes the real sign-in method; the offer screen replaces `silentPasskeyEnrollment` on non-password sign-ins; conditional create kept | web tests under Item 4 (including `login_method_is_passkey_after_passkey_sign_in`) | `web/src/pages/UniversalLogin.tsx` 252-273 and the call sites (~509, 547, 615, 672, 725, 747, 779, 934, 1023); `web/src/lib/webauthn.ts` 150-212; new `web/src/pages/auth/PasskeyOffer.tsx` |
| **LG1a** | `web/src/lib/i18n` (detect, load, format), English catalog for the shared parts, the id-equality and no-literal tests, language switcher in `SignInFrame` footer, `lang`/`dir` | `every_locale_has_exactly_englishs_ids`; `unused_or_missing_ids_fail`; `switcher_sets_lang_and_persists`; `ui_locales_first_supported_wins` | new `web/src/lib/i18n/*`, `web/src/lib/i18n/messages/en.json`; `web/src/components/auth/SignInFrame.tsx` (footer ~LINKS); `web/package.json` (`intl-messageformat`); `THIRD_PARTY_LICENSES.md` |
| **LG1b** | Move `UniversalLogin.tsx`, register, OTP, password, MFA, recovery, magic-link, consent, device and status strings into the catalog; hosted pages only | `no_literal_english_in_hosted_pages` (lint test); screenshot gate at 360 px for `en` | `web/src/pages/{UniversalLogin,RegisterPage,ConsentPage,DevicePage,MagicLink,Invite}.tsx`; `web/src/pages/auth/*`; `web/src/lib/errors.ts` |
| **LG2** | Opt-in error codes on hosted routes (D10): response layer, `ErrorResponse` sites converted to `ApiError` with identical bodies, inventory test, page maps code to message id and sends `X-Treato-Error-Codes: 1` | `hosted_error_has_code_only_when_asked` (inventory; fails with the list of uncoded errors; and a body byte-identical without the header) | new `crates/api/src/error_codes.rs` (layer); `crates/api/src/error.rs` (extension carrying the stored code); `routes.rs` (layer on the hosted routes; CORS `allow_headers`); `handlers/{identify,otp,phone,email_otp,login,register,register_email,passkey_login,magic_link,password_reset,authorize,consents}.rs` (named `ErrorResponse` sites, e.g. `register.rs:42-63`); `web/src/lib/errors.ts` |
| **LG3** | `phone::normalize`, country table, `phone_countries`, picker, fixed `+91` chip; fixes `message_central.rs` splitter; every validator in F7 | `number_outside_phone_countries_gets_the_fixed_refusal`; `uae_nine_digit_number_splits_correctly`; `singapore_ten_digit_total_is_not_sent_to_india`; `every_phone_taking_route_applies_phone_countries`; ‡ `india_rules_unchanged`; ‡ `health_otp_accepts_what_it_accepted`; web picker tests | new `crates/common/src/phone.rs`; `handlers/otp.rs` 91, 232, 491-504; `handlers/phone.rs` 103, 1116; `handlers/phone_attach.rs` 218, 333, 495; `handlers/recovery_ladder.rs` 234; `handlers/admin_users.rs` 272; `handlers/organizations.rs` 292; `handlers/password_reset.rs` 48; `crates/auth/src/message_central.rs` 371-381; `crates/storage/src/users.rs` 689; `crates/common/src/sign_in_experience.rs` 140-330 (`#[serde(default)]`; seed test `:346`); new `web/src/components/CountryPicker.tsx`; `UniversalLogin.tsx` 312-340, 1082; `RegisterPage.tsx` |
| **LG4** | `<n4>`, `users.locale`, `PUT /profile` locale, locale chain for e-mail, shipped e-mail copy files for the translated list (after TP1's slot refactor) | `email_uses_recipient_locale_then_request_locale`; `every_template_in_the_translated_list_has_every_locale` | `migrations/<n4>_user_locale.sql`; `crates/common/src/email.rs` 58-700; new `crates/common/templates/*.json`; `crates/auth/src/email.rs` 62-110; `handlers/profile.rs` |
| **LG5** | `hi`, `te`, `ta`, `bn` (and `kn`) catalogs (draft, marked unreviewed), enabled list empty until review | equality tests for every locale; screenshots at 360 px in each | `web/src/lib/i18n/messages/{hi,te,ta,bn,kn}.json`; `web/src/lib/i18n/locales.ts` |
| **SR1** | `<n3>`, pure rule model (match, normalise, order), disposable list and script | `allow_beats_block`; `block_catches_plus_tag`; `wildcard_matches_label_only`; `unicode_domain_entry_rejected`; `disposable_domain_refused` | `migrations/<n3>_signup_rules.sql`; new `crates/common/src/signup_rules.rs`; `crates/storage/src/signup_rules.rs`; `crates/common/data/disposable_domains.txt`; `scripts/refresh-disposable-domains.sh`; `THIRD_PARTY_LICENSES.md`; `crates/storage/tests/user_delete_foreign_keys.rs` |
| **SR2** | `Admitted`, `SignupRuleStore::admit`, `UserStore::create_admitted` at every creation site; the allowlist test; start endpoints quiet no-send (including `/register` and `/register/email/start`); public `sign_up.mode` | `restricted_app_refuses_new_phone_with_no_invitation`; `closed_start_answers_identically...`; `closed_register_and_register_email_start_answer_like_open`; `every_creation_site_holds_an_admitted_proof`; ‡ `health_sign_up_unchanged_with_default_policy`; `sso_domain_person_never_blocked` | `crates/storage/src/users.rs` (189, 199); `handlers/{otp.rs:614,phone.rs:360,register.rs:112,register_email.rs:455,login.rs:2292,email_otp.rs:703,health_otp.rs:734,upstream.rs:550,magic_link.rs:347,admin_users.rs:505,sso_flow.rs:521}`; `handlers/sign_in_experience.rs` 329 |
| **SR3** | Admin routes, step-up purpose `SignUpRulesChange` (`console_sign_up_rules_change`), dry run, audit keys | `put_needs_step_up`; `dry_run_counts_last_30_days`; `entry_cap_5000` | new `handlers/signup_rules_admin.rs`; `routes.rs` admin group; `crates/common/src/mobile_auth.rs` 141; `handlers/console_guard.rs` 168-236 (`ConsolePurpose`, `ALL`); `crates/common/src/audit.rs` (`EVENT_ONLY`), `crates/common/src/webhook.rs` (`UNMAPPED_AUDIT_KEYS`) |
| **SR4** | Console "Sign-up rules" page; hosted "by invitation" notice | web: `restricted_app_shows_notice`; `list_editor_adds_and_removes` | new `web/src/pages/dashboard/SignUpRules.tsx`; `web/src/App.tsx`; `web/src/components/Sidebar.tsx`; `UniversalLogin.tsx` |
| **TP1** | Refactor every e-mail template into slots and escape every value (first test below), `<n5>`, slot model, validation, rendering through overrides (`OverrideSource`), locked set | `every_template_escapes_user_values` (fails today); the slot tests under Item 7 | `migrations/<n5>_message_templates.sql`; `crates/common/src/email.rs` (`escape_html` 187, `subject` 203, variants 242-245, 473, 649-678); new `crates/common/src/message_template.rs`; `crates/auth/src/email.rs` 65-97; `crates/storage/src/message_templates.rs`; boot wiring in `crates/api` |
| **TP2** | Admin routes: list, get, put (If-Match), delete, preview, test send, SMS catalogue; step-up `TemplateChange` (`console_template_change`) | `put_needs_step_up_and_owner`; `preview_does_not_save`; `test_send_...rate_limited`; `sms_row_is_never_read_by_a_sender` | new `handlers/message_templates.rs`; `routes.rs`; `crates/common/src/mobile_auth.rs` 141; `handlers/console_guard.rs` 168-236; `crates/common/src/audit.rs` (`EVENT_ONLY`), `crates/common/src/webhook.rs` (`UNMAPPED_AUDIT_KEYS`) |
| **TP3** | Console "Messages" page and SMS tab | web: sandboxed iframe; revert; variable chips | new `web/src/pages/dashboard/Messages.tsx`; `web/src/App.tsx`; `web/src/components/Sidebar.tsx` |
| **BR1** | `<n2>`, `image_assets`, `images::ingest` (decode, limits, re-encode), `GET /media/:id/:hash`, `image_assets` in `ERASED_TABLES` | the image tests under Item 9 | `migrations/<n2>_image_assets.sql`; new `crates/auth/src/images.rs`, `crates/storage/src/image_assets.rs`, `handlers/assets.rs`; `crates/storage/src/erasure.rs`; `Cargo.toml` (`image`); `crates/storage/tests/user_delete_foreign_keys.rs` |
| **BR2** | `<n6>`, typed branding, `GET /branding`, client and org write routes and logo routes, legacy copy, `custom_css_url` retired, `logo_url` kept | the branding tests under Item 8 | `migrations/<n6>_client_branding.sql`; `handlers/branding.rs` (54-60); `handlers/clients.rs`; `handlers/organizations.rs` (branding at 390, 503-545, 583); `crates/common/src/organization.rs` 32; `crates/storage/src/organizations.rs`; `routes.rs` 191-194; `route_policy.rs`; `crates/common/src/mobile_auth.rs` (`org_branding_change`); `crates/common/src/audit.rs`, `webhook.rs` |
| **BR3** | Hosted page shows logo, accent, message and the attribution; org branding on SSO and invitation pages | web tests under Item 8 | `web/src/pages/UniversalLogin.tsx`; `web/src/components/auth/SignInFrame.tsx`; `web/src/styles/signin-frame.css`; `web/src/lib/app-name.ts`; `web/src/pages/auth/SsoFinish.tsx`; `web/src/pages/Invite.tsx`; `web/src/pages/ConsentPage.tsx` (70, reads the branding route) |
| **BR4** | Console branding editor and `HostedPreview`; organization Profile tab | `HostedPreview` equals page; contrast refusal shown | new `web/src/components/branding/HostedPreview.tsx`; `web/src/pages/dashboard/Applications.tsx`; `web/src/pages/account/OrgProfileTab.tsx` |
| **AC1** | Avatar routes and page control (crop, upload, remove) | avatar tests under Item 9 | `handlers/profile.rs`; `routes.rs` 254-255; `handlers/userinfo.rs` 41-49; `web/src/pages/account/MyProfile.tsx`; `web/src/lib/api.ts` |
| **AC2** | Phone section on Login methods | web tests under Item 9 | `web/src/pages/account/Credentials.tsx`; `web/src/lib/api.ts`; `CountryPicker.tsx` |
| **AC3** | `PUT /2fa/passkeys/:id` and inline rename | rename tests under Item 9 | `handlers/passkey.rs` 399-411; `routes.rs` 275-276; `route_policy.rs`; `crates/common/src/audit.rs` (`User.Passkey.Renamed`); `web/src/pages/account/MySecurity.tsx` 20-50, 256 |
| **AC4** | Domains tab and `DELETE .../domains/:domain_id` with `domain_in_use` | domain tests under Item 9 | `handlers/sso.rs` 743, 889, 998; `crates/storage/src/organizations.rs`; `routes.rs` 442-447; `route_policy.rs`; `crates/common/src/mobile_auth.rs` (`org_domain_remove`); `web/src/pages/account/OrganizationSettings.tsx` 20, 199-227; new `OrgDomainsTab.tsx` |
| **AC5** | Privacy page: consents and rights requests | web tests under Item 9 | new `web/src/pages/account/Privacy.tsx`; `web/src/App.tsx` 63-120, 370-380; `web/src/lib/api.ts` |
| **DOC1** | Docs: `PARITY_PLAN.md` Wave 5 status (item 1 cut), `DEVELOPER_GUIDE.md` (OIDC session, `end_session`, `prompt`, branding, locales, `social_sign_in_removed`), `docs/compliance` notes, brain notes | docs: link check | `docs/PARITY_PLAN.md` 202-215; `docs/DEVELOPER_GUIDE.md`; `docs/AUTH_FLOWS_MAP.md`; brain `Auth/` and `Operations/System runbook.md` |

### Verification Plan

*   **Build and lint:** `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`.
    No local Postgres or backend (founder rule): DB tests run against the dev server's `treato_test_*`
    databases with `TREATO_REQUIRE_DB=1` and `-j2`.
*   **Unit and handler tests:** `cargo test --workspace`; every row's first test above.
*   **Upgrade:** `upgrade_from_deployed.rs` applies the seven migrations over a copy of the deployed
    schema.
*   **Web:** `cd web && npm run typecheck && npm test && npm run design:sync:check`; a build to
    `/tmp/treato-auth-dist` (never into `../static`); `scripts/shots.mjs` for every new or changed
    screen, read by a person, per `auth-ui`.
*   **Live check in the T3 preview pane** against a local Treato ID on a `treato_test_*` database, one
    record per screen, including: login with `prompt=none` and `login_hint` URLs, `end_session`, the passkey
    offer (needs a real platform authenticator: a founder device), the picker, each locale, the branding
    preview, the privacy page.
*   **Security:** the `security-review` checklist per commit; `cargo audit` with BR1.
*   **Drills (DEV, by the founder):** (1) sign in to the website, open the clinic app: no login page;
    (2) `end_session` from one app: both stop refreshing; (3) before any production deploy, the founder re-runs the read-only count of accounts with a
    `social_accounts` row and no verified e-mail or phone (expect zero, Item 1); (4) native review of each
    locale's strings; (5) one e-mail edit and revert in Hindi; (6) the OIDC cookie on Safari and Chrome (a cross-site top-level `GET` to `/authorize` carries it; a
    cross-site `POST` does not set it).
*   **Not claimed:** nothing here is deployed or live-checked; a pass on the in-process harness is not a
    pass on a browser, a real provider or production.

--------------------------------------------------------------------------------

## Review resolution

Revision 2 answers the fresh-context code-accuracy review of revision 1 (`b208a89`; report kept outside
the repository at `.egm/treato-auth-wave5/codebase_review_report.md`: 3 Blockers, 21 Majors, 18 nits; its
summary says 18 Majors, the body lists 21). Each finding was checked against the working tree on 30 Oct
2026. "Accepted" means the claim was verified and the design changed; the section that changed is named.

**Cut with Google and Apple sign-in (founder decision, 30 Oct 2026), no longer applicable:** M1 (social
state and PKCE), M2 (SSO handoff helpers reused for social), M3 (social session `amr`), M4 (Alternative
E), N12 (social function shared with upstream: kept as a constraint in Item 1), the social parts of B2,
M17, M20 and N10, and the social test lists. Alternatives D and E, threats T12 to T16, F4, CUJ 1 and
D7 and D8 were replaced or removed.

**Blockers**
*   **B1 (erasure keeps the user row): accepted.** Verified (`erasure.rs:73-80, 703-731`). F10; `oidc_sessions`,
    `image_assets`, `passkey_prompt_state` in `ERASED_TABLES`; test `erasure_removes_oidc_rows_avatar_and_prompt_state`;
    T28 and the privacy section reworded; `erasure.rs` in OS1, PK1 and BR1.
*   **B2 (creation sites and grep test): accepted, one suggestion contested.** The list is replaced by the
    real sites (magic link added; JIT and invitation accept removed; `sso_flow.rs:521` exempt). The guard is
    an `Admitted` proof plus a `User::new(` allowlist test (D12). **Contested:** making the plain
    `create`/`create_in` `pub(crate)`: they live in `treato-storage` and are called from `treato-api`, so
    `pub(crate)` would hide them from production too; the proof type gives the compile-time guard instead.
*   **B3 (D10 versus `ApiError::coded`): accepted, remedy changed.** Verified (`error.rs:157-166`).
    `ApiError::coded` is for new routes only. **Changed:** the review proposed a third body shape
    `{"error": text, "code": code}` for everyone; that still changes what apps receive, so the `code` is
    opt-in per request (`X-Treato-Error-Codes: 1`, a response layer that sends the code a plain `ApiError`
    already stores). `ErrorResponse` sites are named in LG2.

**Majors**
*   M5 (raw `state` on `POST /authorize`): accepted, verified (`authorize.rs:486, 539`); F9, OS3.
*   M6 (`generate_auth_code` cannot carry assurance): accepted; Item 2 (a), D5, OS2.
*   M7 (public `POST /authorize` has no origin check; miscounted readers): accepted; D20, T31, the
    reader table and G3 now an exact list with aliases.
*   M8 (binding source): accepted; D4 uses `_binding` and `refuse_if_bound`.
*   M9 (`acr_values` order): accepted; baseline < mfa < strong, "any of" rule, unknown ignored, Health unchanged.
*   M10 (revoke paths): accepted; the real list, and the chokepoint in `delete_all_for_user` and
    `revoke_all_except`; "sign out everywhere" keeps the caller's own OIDC row.
*   M11 (email templates have no structure; do not escape): accepted; Item 7 "Refactor first", TP1, T33.
*   M12 (phone validators): accepted; Singapore claim verified (ten digits in all go out as `+91`); F7, LG3.
*   M13 (tests that already pass): accepted; positive lead test per commit, negatives marked ‡, OS5 asserts
    a `Location` the single-page-app fallback cannot give.
*   M14 (serial `UniversalLogin.tsx` list): accepted; LG1b, LG3, SR4, PK2, OS6, BR3 (SO3 gone).
*   M15 (retention class touches more files): accepted; Item 2 data model, OS1.
*   M16 (open schemas): accepted. **Choice differs from the review's wording:** the default policy row is a
    NULL `client_id` with two partial unique indexes, no sentinel `'*'`; every `updated_by` and `created_by`
    is `ON DELETE SET NULL` (migration 059), and `user_delete_foreign_keys.rs` is extended.
*   M17 (step-up and audit registries): accepted; each commit names `valid_step_up_purpose`,
    `ConsolePurpose::ALL`, `EVENT_ONLY` and `UNMAPPED_AUDIT_KEYS`; `User.Passkey.Renamed`, `Session.Oidc.*`,
    and (my choice) `SignInExperience.SignUpRules.*` and `.MessageTemplate.*`, `Application.Branding.Updated`.
*   M18 (`logo_url` fate): accepted; kept for `GET /clients/:id/branding`, not imported, console field replaced by upload.
*   M19 (passkey offer needs the sign-in method): accepted; `completeLogin` takes the real method (PK2).
*   M20 (quiet no-send list; `DELETE /web/session`): accepted; `/register` and `/register/email/start` added;
    `DELETE /web/session` ends this browser's row only.
*   M21 (PAR and malformed `max_age`): accepted; new fields as `Option<String>`, PAR merge, error redirect.

**Nits:** N1 (`logo_url` is 001; the rest of the branding columns are 002: verified, text corrected), N2,
N3, N4, N5, N6, N7, N8, N9 (`/media/`), N10 (adapted to the cut: external avatars show initials), N11,
N13, N14, N15, N16, N17 (commit renamed DOC1) and N18 are accepted and applied. Line hints are still
starting points (the tree is moving; migrations already reach 075).

**Contested overall:** only the `pub(crate)` remedy in B2 and the response shape in B3.

**Still open, for the founder:** none that blocks building. The Q1 to Q6 product choices are unchanged,
and the production count in Item 1 is a deploy-time check.

--------------------------------------------------------------------------------

*Drafted with EGM*
