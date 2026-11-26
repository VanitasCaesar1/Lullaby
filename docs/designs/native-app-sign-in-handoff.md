# Native app sign-in hand-off (Treato Clinic desktop)

*   **Author:** claude-workspace (for the founder)
*   **Status:** Approved (founder: "audit properly go all out and do it properly", 30 Oct 2026; EGM gates auto-accepted per the founder's standing rule)
*   **Date:** 2026-10-30 (revision 2, after Goldfish review: zoom-out, design, codebase-details)
*   **Repositories:** treato-auth (`web/`) owns the browser half; treato-clinic (`src-tauri/`, `src/`) owns the app half. Each half works with the other half old or new.

--------------------------------------------------------------------------------

## Overview

The Treato Clinic desktop app signs in in the system browser (OAuth 2.0 code
flow with PKCE) and gets the result back through the private-use link
`treato-clinic://auth/callback?code=…&state=…`. On 30 Oct 2026 the founder
signed in this way and nothing on either side said it had worked. This design
gives the browser a "you're signed in" screen with a real **Open Treato
Clinic** button, and makes the app come forward and say what is happening at
each step.

## The Problem

**What happened on 30 Oct (evidence).** The founder pressed "Verify & Continue"
at about 14:16 IST. The browser stayed on the code screen. The installed app
(1.0.2) logged no "Ignored a sign-in callback" line, and at 14:27 it was signed
in on the front desk. So the link was delivered and accepted; the sign-in
finished silently behind the browser. The failure is the missing
acknowledgement on both sides, not delivery.

Read from the code (treato-auth `002aa9c`, treato-clinic `928369a`):

**Browser (treato-auth `web/`)**

1. Every successful sign-in leaves through `followOAuthResult`
   (`web/src/lib/oauth.ts:186-193`), which sets `window.location.href` to the
   app link after several awaited requests (passkey enrolment, terms check,
   `POST /authorize`). The consent page does the same (`ConsentPage.tsx:123`).
   Nothing is shown afterwards; the code screen's button turns active again with
   the digits still in place.
2. Browsers only open an outside app after a recent click and may ask first.
   After seconds of requests that click may no longer count (Chromium's external
   protocol handler; HTML "transient activation"). If the jump is blocked or the
   prompt dismissed, there is no way to try again.

**App (treato-clinic)**

3. `stash_callback` (`src-tauri/src/lib.rs:181-200`) hands the code to the page
   but never shows or focuses the window, so on macOS the sign-in finishes
   behind the browser. (Windows and Linux raise it through the single-instance
   callback, `lib.rs:964-966`.)
4. The waiting screen (`src/components/auth/DesktopSignIn.tsx:107-117`) says
   "Finish in the browser. This window continues on its own." the whole time,
   including during the five requests of the code exchange. There is no
   "Signing you in…", no timeout and no "Signed in as …" (the name
   `handleAuthCallback` returns is discarded at `:57`).
5. The link reaches the page three ways: Rust's `auth-callback` event, the
   plugin's `onOpenUrl` and `getCurrent()` (`tauri-bridge.ts:310-355`). The
   last two skip Rust's check that the link belongs to the sign-in in progress,
   and on macOS `getCurrent()` keeps returning the last link the app was opened
   with, so the sign-in screen re-runs an old code when it mounts and shows
   "That sign-in expired" unprompted.
6. "Open the browser again" calls `get_login_url`, which mints a new PKCE and
   state (`lib.rs:295-305`), so finishing in the first tab then fails.
7. A link carrying `error=` (sign-in refused in the browser) is not parsed
   (`parse_oauth_callback`, `auth.rs:90`), so the app keeps waiting.
8. No tests cover `stash_callback`, the bridge's callback paths or the sign-in
   screen.

## Goals

*   After signing in from the desktop app, the browser shows "You're signed in"
    and an **Open Treato Clinic** button that works by a real click, on every
    method (code, password, passkey, magic link, SSO, consent).
*   The app comes to the front when the link for the sign-in in progress
    arrives, and its screen always says what is happening: waiting, signing in,
    signed in (with the name), or what went wrong and what to do.
*   A stray, old or forged link never signs anyone in, never raises the window
    when no sign-in is in progress, and never replaces a real message.
*   The authorization code never appears in a page address, history entry or
    log; codes stay single-use, 5 minutes, PKCE-bound (unchanged).
*   No endpoint changes shape, and the other client apps behave exactly as today.

## Non-Goals

*   Loopback redirects, the device grant and server rendezvous (see
    Alternatives).
*   Renaming the scheme to RFC 8252's reverse-domain form (future).
*   Finishing a sign-in that was started before the app quit (the PKCE verifier
    stays in memory only).
*   A "Copy sign-in link" button: whoever gets that link can sign in to *their*
    own account and send the app a code that passes our state and PKCE checks
    (login CSRF). The browser button covers the wrong-browser case.
*   A Cancel command: "Sign in again" replaces the attempt.
*   Changing `GET /authorize`'s instant redirect when a browser session already
    exists; the app still comes forward and confirms.

## Open Questions

*   None blocking. Chrome's exact handling of a jump after async work and
    Safari's prompt wording are unverified; the button makes the design
    independent of both.

## Critical User Journeys (CUJs)

### CUJ 1: Receptionist signs in from the desktop app

*   **Given**: Treato Clinic is open on the sign-in screen.
*   **When**: She presses "Sign in in your browser", enters her phone and code,
    and presses "Verify & Continue".
*   **Then**: The browser shows "You're signed in" and "Opening Treato
    Clinic…" with an **Open Treato Clinic** button and the hint "Your browser
    may ask to open Treato Clinic. Choose Open." The app comes to the front
    showing "Signing you in…", then her clinic with a "Signed in as Lakshmi"
    notice. Once she presses the button the tab says "You can close this tab."

### CUJ 2: The browser blocks or asks before opening the app

*   **Given**: The automatic jump was blocked or the prompt dismissed.
*   **When**: She presses **Open Treato Clinic**.
*   **Then**: The app opens (a real click). Pressing it twice is harmless: the
    second link is for a sign-in already used and the app ignores it quietly.

### CUJ 3: Wrong browser tab, closed tab, long wait

*   **Given**: The app is waiting.
*   **When**: She closed the tab, or ten minutes pass.
*   **Then**: **Open the browser again** reopens the same sign-in (no new
    attempt). After ten minutes the app says "That sign-in timed out" with
    **Sign in again**. If she then finishes in the old tab after all, the app
    still signs her in (the app's own 10-minute limit decides, not the timer on
    screen).

### CUJ 4: An old link arrives

*   **Given**: The app is waiting on a newer attempt, or is not waiting at all.
*   **When**: A link from an earlier attempt opens the app.
*   **Then**: Waiting on a newer attempt: the app comes forward and says "That
    link was from an earlier sign-in. Use the newest browser tab." and keeps
    waiting. Not waiting: nothing happens and the window stays where it is.

### CUJ 5: The browser page is refreshed or left open

*   **Given**: The browser shows the hand-off screen.
*   **When**: She refreshes it, or comes back after 4½ minutes.
*   **Then**: Refresh: "This sign-in is finished. Go back to Treato Clinic."
    with no button (the code lived only in the page's memory). After 4½
    minutes: "This sign-in has expired. In Treato Clinic, press Sign in
    again." with no button.

### CUJ 6: Sign-in refused in the browser

*   **Given**: The browser returns `error=` (for example consent denied).
*   **Then**: The page says "Returning to Treato Clinic" with the Open button;
    the app comes forward and says "Sign-in was cancelled in the browser." with
    **Sign in again**.

## Technical Plan (Architecture)

```text
App                              Browser (auth site)                   Auth server
get_login_url ─ open ──────────▶ /universal-login … Verify
 (PKCE + state, 10 min)           POST /authorize ─────────────────────▶ code (5 min, single use)
                                  ◀──── {redirect_uri:"treato-clinic://auth/callback?code&state"}
                                  followOAuthResult / ConsentPage:
                                   desktop client + its own scheme?
                                     yes → keep {url, clientId, at} in memory,
                                           replace-navigate to /signed-in?client_id=…
                                     no  → location.href = url (as today)
                                  /signed-in: "You're signed in", try link once,
                                   [Open Treato Clinic] (click), expires at 4½ min
 ◀──────────────── treato-clinic://auth/callback?code&state   (or ?error=&state)
on_open_url → stash_callback → verdict (pure, auth.rs):
  no sign-in in progress     → log, nothing else
  code + matching live state → raise window, pending_auth, emit auth-callback
  error + matching state     → raise, clear PKCE, emit auth-callback-failed
  state of another attempt   → raise, emit auth-callback-ignored {earlier_attempt}
  attempt expired            → raise, emit auth-callback-ignored {expired}
DesktopSignIn (sign-in-flow.ts): idle → waiting → signing_in → dashboard + toast
                                          ↘ timed_out / failed → Sign in again
```

**Browser.** The hand-off applies only to clients listed in a small table
(`treato-clinic-desktop` → name "Treato Clinic", scheme `treato-clinic:`,
download page `https://clinic.treatoapp.com/#platforms`), and only when the
link starts with that client's own scheme. Every other client and link keeps
today's direct jump, so mobile in-app browser sessions see the redirect exactly
as before. The server has already matched the link exactly against the client's
registered list; the scheme allow-list is a second guard, because the admin
console accepts any URI with a `:`. The link is held in module memory with the
client id and the time it was issued, like the existing `consentHandoff`
(`oauth.ts:159-180`); the address carries only `client_id`, which the sign-in
frame needs for the clinic layout. `/signed-in` replaces the code screen in
history, so Back does not return to it. It tries the link once on arrival, then
offers the button; at 4½ minutes (the code lives 5) it switches to the expired
message. Without a held link (refresh, direct visit) it shows a neutral
"finished" message, never "You're signed in", so the page cannot be used to
fake a success.

**App.** Rust is the only judge of an incoming link. A pure function in
`auth.rs` turns the link and the sign-in in progress into a verdict; it reuses
the existing parser, extended to read `error=`. The window is raised only when a
sign-in is in progress, so a web page cannot pull the app forward at will. Events
are only emitted while a sign-in is in progress, which is exactly when the
sign-in screen is mounted and listening. The bridge drops `getCurrent()` and the
plugin's `onOpenUrl`; nothing bypasses the check and old links are not replayed.
A duplicate link after the code was used (the PKCE is consumed at the start of
the exchange, `lib.rs:347`) finds no sign-in in progress and is ignored quietly,
so it cannot overwrite a real error.

The screen is a pure state machine (`idle`, `waiting`, `signing_in`, `failed`,
`timed_out`) so its rules are unit-tested without a DOM. A callback is taken in
`waiting` or `timed_out`; an `ignored` reason only changes the screen in
`waiting`; "Open the browser again" reopens the same URL; "Sign in again" mints
a new attempt. Success navigates as today and shows a toast "Signed in as
<name>" from the exchange's result.

## Alternatives Considered

### Alternative A: Loopback redirect served by the app

*   **Pros**: The app serves its own success page; no browser prompt.
*   **Cons**: A local listener, any-port redirect rules on the server, and new
    failure modes (proxies, HTTPS-forcing extensions, security software) on the
    low-end Windows machines we target. Microsoft calls its UX "subpar".
*   **Reason for Rejection**: Delivery already works (30 Oct evidence); the gap
    is acknowledgement, which the hand-off screen fixes.

### Alternative B: Device authorization grant (RFC 8628) or server rendezvous

*   **Pros**: No browser-to-app jump at all; `/device` exists on the server.
*   **Cons**: The receptionist reads and types a code, or the app polls a new
    endpoint; more steps for every sign-in to fix a jump that works.
*   **Reason for Rejection**: Worse everyday experience; keep as the fallback if
    Windows testing shows the link failing.

### Alternative C: Server-rendered page for every native redirect

*   **Cons**: Changes `GET /authorize`'s response shape for ten clients.
*   **Reason for Rejection**: Breaks the no-shape-change rule.

### Alternative D: Keep the automatic jump and add text

*   **Reason for Rejection**: Leaves the code screen looking unfinished and the
    blocked-jump case unsolved.

--------------------------------------------------------------------------------

## Non-Functional Requirements

*   **Security & Privacy**: Codes stay single-use, 5 minutes, PKCE-bound. The
    code is never in a page address, history or our logs. `/signed-in` loads
    nothing new from third parties; besides the sign-in frame's own links
    (Treato home, Help, Privacy, Terms) it adds only the app link and the
    download page (`rel="noreferrer"`). The page opens only the allow-listed
    scheme of an allow-listed client. The app trusts no link it did not start
    (live PKCE + state), which covers forged links and links passed on the
    command line, and raises the window only for its own sign-in.
*   **Performance**: `/signed-in` is lazy-loaded like the other hosted pages; no
    new libraries. The app adds one timer while waiting.
*   **Rollout & Rollback**: treato-auth `main` deploys to DEV on push (founder's
    go-ahead per that repo's rules); production is the founder's manual deploy.
    The app ships to beta first, then stable on the founder's go-ahead; a pass
    on a real Windows laptop is recommended before stable. Rollback is a revert
    on either side.

--------------------------------------------------------------------------------

### Additional Resources

*   RFC 8252 (native apps), RFC 9700 §4.2.4 (code leakage), RFC 8628 (device grant)
*   Chromium `external_protocol_handler.h`; HTML spec, user activation
*   Tauri 2 deep-linking and single-instance docs
*   Goldfish reviews of revision 1 (zoom-out, design, codebase-details), 30 Oct 2026

### Future Improvements

*   Reverse-domain scheme registered alongside `treato-clinic://` for a release.
*   URL-encode `state` in `authorize.rs` `authorize_with_token` (`:486`, `:539`),
    `build_redirect` (`:920`) and `redirect_error` (`:983`). Our clients send
    URL-safe `state`, so it is not urgent.
*   Validate redirect URI schemes at client registration (`clients.rs:274`).

--------------------------------------------------------------------------------

## Detailed Implementation Plan

### treato-auth (`web/`)

#### 1. `web/src/lib/app-handoff.ts` (Create)

*   Table of desktop clients: `{ clientId, name, scheme, downloadUrl }` with
    `treato-clinic-desktop`.
*   `handoffClient(clientId, url)`: the table entry when `url` starts with that
    entry's scheme, else `null`.
*   Held hand-off: `holdHandoff({ url, clientId, at })`, `heldHandoff()` (module
    memory, gone on reload).
*   `handoffView(held, now)`: `'none' | 'open' | 'refused' | 'expired'`
    (`refused` when the link's query has `error`; `expired` after 4½ minutes).

#### 2. `web/src/lib/app-handoff.test.ts` (Create)

*   Vitest (node): scheme allow-list (desktop client + its scheme; other scheme;
    https; unknown client), hold/read, every `handoffView` outcome and the 4½
    minute boundary.

#### 3. `web/src/lib/oauth.ts` (Modify)

*   `leaveForApp(redirectUrl, navigate, clientId)`: if `handoffClient` matches,
    hold it and `navigate('/signed-in?client_id=…', { replace: true })`; else
    `window.location.href = redirectUrl`. `followOAuthResult` uses it after the
    consent branch, with the client id from the current address.

#### 4. `web/src/pages/ConsentPage.tsx` (Modify)

*   Line 123 uses `leaveForApp` with the consent request's client id.

#### 5. `web/src/pages/AppHandoff.tsx` (Create)

*   In `SignInFrame` (Maya `cheer` when open), in the `StatusCard` layout, using
    shadcn `Button` and the website tokens (auth-ui skill). Views: `open` (title,
    "Opening …", auto-try once, button, browser-prompt hint, then "You can
    close this tab."; download line), `refused`, `expired`, `none`. The app name
    comes from the table.

#### 6. `web/src/App.tsx` (Modify)

*   Lazy route `/signed-in` → `AppHandoff`, public, beside `/universal-login`.

`MagicLink.tsx` and `auth/SsoFinish.tsx` already call `followOAuthResult`.

### treato-clinic

#### 7. `src-tauri/src/auth.rs` (Modify)

*   `parse_oauth_callback` result gains the error case:
    `enum OAuthCallback { Code { code, state }, Error { error, state } }`.
*   Pure `callback_verdict(callback, pending: Option<(&str /*state*/, bool /*expired*/)>)
    -> Verdict { Ignore, Accept, Refused, EarlierAttempt, Expired }`.
*   Tests: every verdict, plus the existing parser cases.

#### 8. `src-tauri/src/lib.rs` (Modify)

*   `stash_callback` uses the verdict: `Ignore` → log only; otherwise
    `shell::show_main_window`, then `Accept` → today's path; `Refused` → clear
    PKCE and emit `auth-callback-failed`; `EarlierAttempt`/`Expired` → emit
    `auth-callback-ignored { reason }`.
*   `handle_auth_callback` uses the new parser type (no behaviour change).

#### 9. `src/lib/desktop/tauri-bridge.ts`, `index.ts` (Modify)

*   `onAuthCallback`: `take_pending_auth` plus the Rust `auth-callback` event
    only (drop `getCurrent()` and `onOpenUrl`).
*   `onAuthCallbackNotice(cb)`: listens to `auth-callback-ignored` and
    `auth-callback-failed`.
*   `openLoginInBrowser()` returns the URL it opened; `reopenLogin(url)` opens
    it again without a new attempt.

#### 10. `src/lib/desktop/sign-in-flow.ts` and `.test.ts` (Create)

*   The state machine and `messageFor` (keeps today's `unavailable` and expiry
    mappings; adds offline, earlier attempt, refused, timed out). Tests for every
    transition.

#### 11. `src/components/auth/DesktopSignIn.tsx` (Modify)

*   Driven by `sign-in-flow`: waiting copy and **Open the browser again**
    (same URL); "Signing you in…" with a spinner; on success the toast
    "Signed in as {name}" (`toast.success`, `ToastHost` is at the root);
    failed/timed-out sentence and **Sign in again**.

#### 12. `docs/DESKTOP_RUNBOOK.md` (Modify)

*   Manual sign-in test table per OS (focused, behind, minimized, second tab,
    timeout, refused, Windows non-admin install).

### Verification Plan

*   treato-auth `web`: `npm run typecheck`, `npm test`, build to a temp dir,
    eslint on touched files; screenshots of `/signed-in` (`scripts/shots.mjs`,
    the `none` view directly; the `open` view through the real flow on DEV).
*   treato-clinic: `npx tsc --noEmit`, `npx vitest run src/lib/desktop`,
    `cargo test --lib`, eslint on touched files.
*   End to end: a beta desktop build on this Mac against production auth once
    the founder deploys treato-auth to production; before that, the browser
    half on DEV with a debug app (devauth).

--------------------------------------------------------------------------------

*Drafted with EGM*
