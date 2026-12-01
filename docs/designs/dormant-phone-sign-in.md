# A phone-code sign-in with a stale number (recycled numbers)

Status: approved and built, 1 Dec 2026, after a five-stage review (`.egm/dormant-phone/consolidated_review_report.md`).

## Goal

A code sent to a phone number proves who holds the number today, not who held it when it was put on a login. When a
number has not been used to sign in to its login for a long time, a code to it alone no longer grants access to that
login. The person is sent to a proof the old owner still controls (the login's email), and nothing is handed over.

## Non-goals

- SIM swap on a number in active use. The change notices (`phone_attach::commit_attach`,
  `email_change::confirm_email_change`) tell the owner after a change, and step-up proofs guard sensitive actions;
  neither stops a SIM swap, and this design doesn't either.
- Telling the old owner on the phone itself (the SMS service sends codes only).
- Freeing a stale number for its new holder by self-service. An administrator can already change a user's phone
  (`PATCH /admin/users/:id`).
- Merging logins.

## Problem

Carriers give an inactive number to someone new after a period that varies by country and carrier. Four routes grant
access to an existing login with nothing but a code to its phone:

- `POST /otp/verify` (`otp::otp_verify` → `resolve_or_create_user` → `sign_in_proven`);
- `POST /phone/otp/verify` (`phone::verify_otp` → `phone::resolve_phone_user`);
- the SMS password reset (`password_reset.rs`, `OtpAction::PasswordReset`), after which `/login/phone` signs in with
  the new password;
- the recovery ladder's phone rung (`recovery_ladder::rungs_for`): a login without an authenticator needs one rung,
  and a phone verified more than 7 days ago counts.

So the new holder of a recycled number gets the previous owner's login, and everything apps hold for it.

## What exists

- **Phone sign-ins anchor their session to the number.** `factor_anchor::phone_factor_ref` stores
  `FactorRef::Phone(credential_id)` as the session's `auth_factor_ref`; sessions carry `last_used`, updated on each
  refresh. Expired sessions are deleted (`cleanup_expired_sessions`).
- **The phone credential** has `verified_at` (set when the number is proven by attach or first sign-in).
- **A legacy path**: both resolvers turn a match on the old `users.phone` column into a credential with
  `verified_at = now`. `rungs_for` already judges such a phone from the user row instead.
- **"Verified email"** is defined in `rungs_for`: a verified Email credential, else the legacy column when
  `email_verified`, never an `@lullaby.local` placeholder.
- **Email-code sign-in** (`/email/otp/send`, `/email/otp/verify`) reaches the same login and goes through
  `passwordless_second_factor`, so an owed authenticator code or enrolment already applies to it.
- **Adaptive MFA** has an `inactivity` signal (`adaptive_mfa.rs`). It measures the login, adds a step only for logins
  with an authenticator, and on the phone routes it never fires for long-idle logins, because the resolvers write
  `last_login = now` before it is read. That is a separate bug (see "Related fix").

## Design

### The signal: when a number is stale

A phone credential's **last use** is the newest of:

1. its `verified_at`;
2. the `last_used` of the login's sessions whose `auth_factor_ref` is this credential.

For a legacy `users.phone` match that has no credential yet, the last use is the user's `last_login`, else
`created_at` (the resolver's fresh `verified_at` must not count).

The number is **stale** when its last use is older than `stale_phone_days`. A login used daily by phone keeps its
sessions refreshing, so it is never stale. A number left on a login that is used only by email does become stale,
which is intended: the email still works.

### What a stale number gets

On the two sign-in routes, after the code is checked and before any tokens:

- **Precedence.** If the login owes an authenticator code (`owed_after_passwordless` → `Code`), that step is unchanged
  and the stale check is skipped: the authenticator proves the owner. Otherwise the stale check comes first, and
  enrolment is never offered before it.
- **A stale number is refused** with HTTP 403 and a stable error code `phone_sign_in_stale`. When the login has a
  verified email, the response carries a masked hint (`email_hint`, such as `a••••@example.com`) so the client can
  offer "Sign in with your email instead". Without one, the response has no hint and the client points to support.
- The refusal changes nothing: no tokens, no `last_login` write, no credential change. It is audited
  (`PhoneSignInStale`) and counted like a failed sign-in for rate limiting, so it can't be used to probe numbers
  faster than codes allow.

On the SMS password reset and the recovery ladder:

- The SMS reset still sends its code to any number (refusing at send would tell anyone which numbers have a login);
  completing it with the code to a stale number is refused (`403`), so no password is set. The email reset is
  unchanged.
- In `rungs_for`, a stale phone is not a rung (one more filter beside the 7-day one), so the ladder asks for the
  email or a backup code.

Routes that need a signed-in session first (`reauth`, `merge`, `phone_attach`, account deletion codes) are out of
scope: the session already proves more than the phone.

### The setting

`stale_phone_days` in the sign-in experience (its own column, migration `008`): unset by default (rule off, so an
upgrade changes nothing), otherwise 30 to 730, set by `PUT /admin/sign-in-experience`; a console field can follow (the
console sends back the whole row it read, so it keeps the value). It is
deployment-wide; there is no per-client opt-out (a client id on these routes is whatever the request says).

## What apps see

- A new error from `/otp/verify` and `/phone/otp/verify`: 403, `{"error": "phone_sign_in_stale", "message": "...",
  "email_hint": "a***@example.com"}` (hint optional), the shape of the organization policy refusals. Apps that don't
  know it show the message, which says to sign in another way or contact support.
- Completing the SMS password reset can answer 403 with a message to reset by email.
- Nothing else changes: no new MFA method, no new claim, no webhook event.

## Alternatives considered

- **An emailed code inside the phone sign-in** (a new `/login/mfa` method): smoother, but it needs a new amr value,
  hosted-page and client support, resend and guessing limits; email sign-in already exists.
- **Hand the number to the new holder** (detach it, new login): self-service for new holders, but a real owner back
  after the period lands in an empty login, and detaching needs a single transaction over the credential and the
  legacy column.
- **Let in with a flag**: the protection would depend on every app, and the flag would have to live on the session.
- **Measuring the login (`last_login`)**: misses numbers abandoned on logins used by email, and calls refresh-only
  users idle.
- **Asking the carrier whether the number changed hands**: tied to one provider (rule 6), and few offer it.
- **A per-client opt-out, a "this wasn't me" freeze link, self-service release**: not needed yet.

## Risks and mitigations

- **Real owners who sign in rarely are refused.** Apps with occasional use should set a long period and ask people
  to add an email; the refusal points phone-only people to support. Measured by the `PhoneSignInStale` audit count.
- **New holders can't use the number** until support frees it. Mitigation: the support path (admin phone edit) and
  the error text.
- **Probing whether a number has a login**: the error only appears after a right code to that number, the same as
  today's sign-in, and is rate-limited.
- **Pruned sessions make a number look stale sooner**: it fails safe (a redirect to email).

## Related fix (separate commit)

The phone resolvers write `last_login = now` before the second factor is decided, which defeats the adaptive
`inactivity` signal on the phone routes. Move the write to where tokens are issued, as the password path already does
(`login.rs`: "Don't set last_login yet"). Independent of this design, which doesn't read `last_login` except for the
legacy case.

## Detailed Implementation Plan

Phase 1, the signal and the setting (no behaviour change while unset):

- `stale_phone_days: Option<u16>` on the sign-in experience, validated 30..=730, with the console field and the
  OpenAPI schema.
- A storage query: the newest `last_used` of a user's sessions with a given `auth_factor_ref`.
- One function, `phone_last_use(state, user, credential or legacy) -> DateTime`, and `is_stale(last_use, days, now)`.

Phase 2, the four entry points:

- `/otp/verify` and `/phone/otp/verify`: one shared check after the resolver, with the precedence above, returning
  the `phone_sign_in_stale` refusal. The resolvers must report whether they matched a credential or the legacy column
  and the credential id, and must not write `last_login` before the check passes.
- SMS password reset: the same check before sending.
- `rungs_for`: the stale filter.

Phase 3, documentation: the mdBook pages for phone sign-in, password reset, recovery and the sign-in experience
setting; the error code in the API reference; `auth-client` regenerated.

Each phase ships as its own commit with its tests and is deployed to a development deployment before the next.

## Tests

- Unit (no database): `is_stale` edges (exactly the limit, unset, a session newer than `verified_at`, legacy case);
  the precedence (authenticator owed, enrolment owed, neither); the masked hint.
- Database (`lullaby_test_*` databases only): a stale number is refused on both routes with and without an email;
  a session refreshed recently keeps the number fresh; a legacy `users.phone` match is judged from the user row; an
  owed authenticator step is unchanged; the SMS reset refuses and the email reset doesn't; the ladder drops the
  phone rung; with the setting unset nothing changes.
- End to end on a development deployment with SMS test mode: a test login whose phone credential and sessions are
  backdated past the limit is refused with the hint, and signs in by email.
