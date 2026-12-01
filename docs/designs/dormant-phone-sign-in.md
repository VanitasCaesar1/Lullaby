# A phone sign-in to a dormant login (recycled numbers)

Status: proposed, 1 Dec 2026. From Borrro's account-recovery design (`docs/designs/account-recovery.md` there, R8).

## Problem

India reissues an inactive mobile number to someone new after about 90 days (TRAI). A phone sign-in
(`POST /otp/verify`) resolves the number to the login whose verified phone it is, so the new holder of a recycled
number signs straight into the previous owner's account: their bookings, messages and payout details in Borrro. A SIM
swap does the same to an active account; that case is covered by the change notices and step-ups, not by this rule.

## Rule

A phone-code sign-in to a login whose `last_login` is more than **90 days** ago (or never, with the login older than 90
days) does not issue tokens at once:

1. **The login has a verified email:** answer the MFA-shaped challenge (`requires_mfa: true`, `mfa_methods:
   ["email_code"]`, a 5-minute `mfa_token`) and send a code to that email. `POST /login/mfa` with
   `method: "email_code"` finishes the sign-in. The person sees "It's been a while: check it's you with the code we
   emailed to a••••@example.com".
2. **No verified email (phone-only):** there is no second proof. The number is treated as recycled: its credential is
   detached from the dormant login (audited `PhoneDetachedDormant`, with a `User.Data.Updated` event), and the sign-in
   continues as a new login for this number. The dormant login keeps everything else, and its owner can recover it
   through support. Apps see a new login (`is_new_user: true`).

Exceptions: a client can opt out per client (`dormant_phone_rule = false`) for apps whose sessions are long-lived
devices; Borrro keeps it on.

## Changes

- `crates/api/src/handlers/otp.rs`: after the code checks and before tokens, the dormancy check (`user.last_login`,
  `user.created_at`), then either the email challenge or the detach and new-login path.
- `crates/api/src/handlers/login.rs`: `email_code` as an MFA method (send at challenge time, verify in `/login/mfa`,
  5 attempts, the same lockout as TOTP).
- Config: `[security] dormant_phone_days = 90` (0 turns the rule off).
- Tests (DB): dormant with email gets the challenge and finishes with the email code; wrong code counts; dormant
  phone-only detaches and creates a new login; active logins are untouched; the opt-out client is untouched.

## Borrro

Borrro already follows `User.Data.Updated` (a detached phone clears nothing in Borrro: the old account keeps its
record; the new login's sign-in makes a new account, which one-number-one-account then allows because the old
account's phone key is released by support or by the detach event). The app shows the `email_code` step like the
authenticator step.
