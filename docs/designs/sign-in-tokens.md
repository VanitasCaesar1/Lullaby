# Sign-in links started by an admin or the backend

*   **Author:** Claude Code (EGM draft), for the Treato founders
*   **Status:** revision 2 (2026-11-05). Revision 1, a Clerk-style token whose working URL is returned to the creator, was reviewed in fresh context the same day by a design reviewer and a codebase reviewer (findings summarised below and in the brain session log for 5 Nov 2026). Both found it unsafe. This revision replaces it.
*   **Parent:** `docs/PARITY_PLAN.md`, "Added to the list, 29 Oct 2026", item 1 (Clerk sign-in tokens).
*   **Evidence level:** source read on treato-auth `main` at `9054e74` (5 Nov 2026): `handlers/magic_link.rs`, `handlers/email_otp.rs`, `handlers/login.rs`, `handlers/console_guard.rs`, `main.rs` (`backend_client`), `middleware.rs` (service scopes).

## Overview

Support, or Treato's backend, can ask Treato ID to send a person a sign-in link. The link is the existing magic link, and Treato ID sends it by e-mail **only to the account's own verified address**. Nobody but the person ever sees the link.

## Why not Clerk's form (revision 1, rejected)

Clerk returns a working sign-in URL to the server that asked for it. Both reviews found that in Treato this would:
*   give whoever created the link a full read-write session as another person. That is more power than impersonation, which is Owner-only and read-only (`console_guard.rs`, `impersonate.rs`);
*   help almost no real support case. A person who can reach their e-mail can already use a magic link; a person who cannot is exactly the caller whose identity support cannot check;
*   let a clinic steer a link into a person's account, through backendgo sending it to contact details the clinic typed in. That contradicts the founder rule that the person owns their identity.
*   It also could not hand off into an app as drafted: a link opened in a fresh browser has no OAuth `state` or PKCE to finish against (`MagicLink.tsx`, `oauth.ts`).

Sending the link only to the verified address removes these risks. It grants nothing the public "e-mail me a sign-in link" button does not already grant.

## Goals

1.  `POST /admin/users/:id/sign-in-link` (console, Support role and up, audited with the actor; a support repair like the verification e-mail, so no step-up) sends the magic link to the account's verified e-mail.
2.  `POST /internal/sign-in-links` `{user_id, client_id?, app_source?}` with a new scope `sign_in_links:send`, held only by `treato-backend` (the handler also pins the client id), does the same. `client_id` and `app_source` ride in the link as they do for the public send.
3.  Both reuse the magic-link send path: the same token store (`one_time_tokens`, purpose `SignIn`), lifetime, rate limits per address, template and sign-in rules at verify (status, organization SSO, second factor owed).
4.  Refusals: `no_verified_email` when the account has no verified e-mail, `account_not_active`, and `method_disabled` when magic links are off.
5.  Audit: `User.SignInLink.Sent` with the actor (admin id, or the machine client), the target id and no address.

## Non-Goals

*   No URL is returned to anyone. No SMS (founder, 2 Nov: texts off).
*   No organization or third-party machine client can send these.

## Also fixed alongside

`/login/mfa` records every sign-in it finishes as `LoginMethod::Password` (`login.rs`, the `fire_login_events` call in the MFA completion). Magic-link and e-mail-code sign-ins that needed a second factor are therefore logged as password sign-ins. The method is now carried with the MFA challenge and recorded as it was.

## Verification Plan

*   **Router tests:**
    *   the console route sends one magic link to the verified address, for Support and up, and is refused for ReadOnly;
    *   the internal route needs the scope and is refused for another machine client holding it;
    *   `no_verified_email` and `account_not_active` are refused;
    *   the link signs in through the existing verify;
    *   the audit row names the actor;
    *   a magic-link sign-in that owed TOTP is recorded as `magic_link`, not `password`.
*   The console step-up sweep classifies the new console write as an exempt support repair.
*   Gates: fmt, clippy, the DB-backed tests for the touched handlers, web typecheck and tests.
