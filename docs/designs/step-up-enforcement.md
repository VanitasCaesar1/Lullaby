# Step-up enforcement for factor and credential changes

Status: implemented on branch `lane/stepup-purposes` (not pushed, not deployed). Date: 2026-11-03.
Owner repo: treato-auth. Follow-up of 3 Nov 2026 (sudo-mode minting, TOTP setup cap): see "3 Nov follow-up". Evidence is source read at `main` 136a947 (before) and this branch (after);
nothing here is live-verified.

## Problem

`POST /2fa/backup/regenerate` needed only a bearer token. A stolen access token could replace the
account's backup codes and keep a way in after the real owner changes their password (a
persistence foothold). `DELETE /2fa/passkeys/:id` had the same hole. Separately, the step-up
purposes `mfa_change`, `password_change`, `passkey_change` and `revoke_other_sessions` were
accepted when minting a proof (`crates/common/src/mobile_auth.rs:157` `valid_step_up_purpose`,
`crates/api/src/handlers/step_up.rs:335`) but no Treato ID route spent them; only `factor_enrol` was
enforced (`handlers/passkey.rs:204`).

## Industry practice

Google, Microsoft and GitHub ("sudo mode") ask for recent re-authentication before an
authentication factor is changed or its recovery material is replaced, whatever the sign-in
strength of the current session. We follow that: a bearer token is proof of a session, not of
presence.

## Inventory (before this change, `main` 136a947)

| Route | Handler | What it required | First-party callers (and what they send) |
|---|---|---|---|
| `POST /2fa/backup/regenerate` | `handlers/backup.rs:141` | Bearer only; 2FA on | treato-auth web `web/src/lib/api.ts:496` via `pages/account/MySecurity.tsx:282`, no body, no proof. No other client (m-new, health, website, clinic: none). |
| `DELETE /2fa/totp` | `handlers/totp.rs:531` | Bearer **and** a current TOTP code or unused backup code (`consume_second_factor`), no attempt cap | treato-auth web `api.ts:488` via `MySecurity.tsx:181`, sends `{code}`. No other client. |
| `DELETE /2fa/passkeys/:id` | `handlers/passkey.rs:462` | Bearer only | treato-auth web `api.ts:494` via `MySecurity.tsx:259`, no proof. treato-m-new `src/lib/auth/passkey.ts:149` (called from `src/app/settings/security.tsx:39`), no proof. Website: lists only (`app/api/auth/passkey/credentials/route.ts:18`). |
| `PUT /password` | `handlers/account.rs:207` | Bearer + current password (attempt-capped, `account.rs:271`); other sessions revoked after | treato-auth web `api.ts:268`; website `app/api/auth/password/route.ts:36` (BFF). |
| `POST /phone/password` (first password) | `handlers/phone.rs:1086` | Bearer + `require_reauth` (phone/email OTP, `phone.rs:1113`); 409 if a password exists | treato-auth web `api.ts:651` (sends `request_id`, `otp`); website `app/api/auth/phone/password/route.ts:33`. |
| `POST /sessions/revoke-all` ("sign out everywhere") | `handlers/security.rs:490` | Bearer only; keeps the caller's session | treato-auth web `api.ts:475` (`pages/dashboard/Sessions.tsx:31`). Website BFF `app/api/auth/sessions/route.ts:45` calls `DELETE /sessions`, which is not a Treato ID route (see Observations). |
| `DELETE /sessions/:id` | `handlers/security.rs:248` | Bearer; own sessions only | website `app/api/auth/sessions/[id]/route.ts:18`. |
| `POST /v1/sessions/revoke-others` | `handlers/security.rs:430` | Bearer + a step-up proof in `X-Treato-Step-Up`, spent in the storage transaction (`revoke_other_sessions` purpose, Health) | treato-health `src/lib/api/security-api.ts:183` sends the proof. |
| `POST /account/email/change` | `handlers/email_change.rs:241` | Bearer + current password, or for a passwordless account a phone OTP (`email_change.rs:276`); then a confirmation token sent to the new address | treato-auth web `api.ts:644`; website `app/api/auth/email/change/route.ts:55`; health `security-api.ts:243`. |
| `POST /phone/attach/send`, `/verify` (change phone) | `handlers/phone_attach.rs:227`, `:353` | Bearer + `authorize_attach` re-auth when the account already has a phone (`phone_attach.rs:245`, `:376`); the new number proves itself by OTP | website `app/api/auth/phone/attach/*`; health `security-api.ts:256`, `:268`. |
| `DELETE /social/accounts/:provider` | `handlers/social.rs:1678` | Bearer; refuses to remove the only sign-in method | not a factor of the account (listed for completeness). |
| `POST /2fa/totp/setup`, `/2fa/passkey/register/start` | `totp.rs:154`, `passkey.rs:258` | Existing rule, unchanged: a new factor on an account that has one needs a `factor_enrol` proof, or the current code to replace an enabled app | unchanged |

## Rules enforced now

All always on. They do **not** follow `console_step_up_required` (that flag only governs the admin
console and `factor_enrol`; a security fix with an off switch is not a fix). A proof is bound to
the user and the session of the bearer token, one purpose, five minutes, spent once
(`spend_account_proof` in `handlers/step_up.rs`).

| Route | Needs now |
|---|---|
| `POST /2fa/backup/regenerate` | A spendable `mfa_change` proof (`X-Treato-Step-Up`), **or** a current authenticator code / unused backup code in the body `{"code": "..."}`. |
| `DELETE /2fa/totp` | The same: an `mfa_change` proof (body `{}`), or `{"code": "..."}` as before. |
| `DELETE /2fa/passkeys/:id` | A spendable `passkey_change` proof. The passkey assertion is the way to mint it: `POST /account/step-up/passkey/start`, then `POST /account/step-up {purpose: "passkey_change", method: "passkey", ...}`. Taking the assertion in a `DELETE` body would be dropped by proxies and would duplicate the ceremony, so the route takes the proof only. |
| `POST /phone/password` (first password) | The phone/email OTP as before, **or** a `password_change` proof (for an account with no phone or inbox to send a code to). |
| `PUT /password` | Unchanged: the current password. A `password_change` proof is not accepted here: an account with a password already proves it, and a proof would let a stolen session skip the one secret the thief lacks. |
| `POST /sessions/revoke-all`, `POST /v1/sessions/revoke-others` | **No new step-up** on `/sessions/revoke-all` (a protective action: it only ends other sessions and keeps the caller's own; asking for a code would make it harder to evict an attacker, which is when it is used). Health's `revoke-others` already needs its proof and keeps it (a first-party contract); `revoke_other_sessions` stays a Health purpose. |
| Email change, phone change | Report only. Both already need re-authentication (password or OTP), and the new address/number proves itself. No change. |

Details that matter:

- A proof in the header is the answer. If a request carries `X-Treato-Step-Up`, the code in the body
  is ignored: a stale proof is refused even beside a valid code, so a client that holds a proof
  learns to mint a fresh one.
- The code path counts against the shared proof-attempt window
  (`reauth::count_proof_attempt`: 10 per 5 minutes per user, `429` over it). Before this, a thief
  with a bearer could try authenticator codes against `DELETE /2fa/totp` without a cap.
- A pending TOTP secret (setup not finished) never proves anything: only an enabled app's secret and
  the unused backup codes are tried.
- A TOTP code works once (`accept_totp_code`); a backup code is spent
  (`consume_backup_code`), even for two simultaneous requests.
- `DELETE /2fa/passkeys/:id` checks the passkey is the caller's before it spends a proof, so a wrong
  id does not burn one.
- A session bound to an organization's IdP is still refused on all of these routes
  (`route_policy.rs`: `BoundPolicy::Refuse`).

### The refusal

```
403 {"error": "step_up_required", "message": "step_up_required", "purpose": "mfa_change"}
```

`error` is the value every client already matches for `403 step_up_required`; `purpose` names the
proof to mint with `POST /account/step-up`, then retry with `X-Treato-Step-Up: <proof_token>`.
A wrong code on the code path is `401 {"error":"Invalid code"}` (as `DELETE /2fa/totp` always
answered). `purpose` is exactly `mfa_change` (backup-code regenerate, TOTP disable),
`passkey_change` (passkey delete) or `password_change` (first password); every `403
step_up_required` body from these routes carries it (tests assert it per route). A proof for
`mfa_change` and `passkey_change` is minted with a passkey or the authenticator app only (3 Nov
follow-up below); `password_change` also takes a code to the phone or inbox.

## Client impact

| Client | Affected? | Required change |
|---|---|---|
| treato-auth `web/src` (account page) | Yes, **updated in this branch** | `MySecurity.tsx` now opens the existing `ConfirmDialog` with `stepUp="mfa_change"` (regenerate) and `stepUp="passkey_change"` (remove passkey); `api.ts` sends the proof. TOTP "Turn off" already collected a code and needs no change. `StepUpPurpose` gained both purposes (`web/src/lib/api/console.ts`). |
| treato-m-new | **Breaks** for removing a passkey | `src/lib/auth/passkey.ts:149` (`deletePasskey`) sends no proof; it now gets `403 step_up_required` (`purpose: passkey_change`). It must mint a proof (`POST /account/step-up/passkey/start` + `POST /account/step-up`, purpose `passkey_change`) and send `X-Treato-Step-Up`. It has no `/account/step-up` client today (its step-up is Health's `/v1/security/step-up`, for account deletion). Listing and adding passkeys are unaffected. |
| treato-website | Not affected | It lists passkeys only, and does not call regenerate, TOTP disable or passkey delete. |
| treato-health | Not affected | It does not call these routes; `revoke-others` already sends its proof. |
| treato-clinic | Not affected | No call to these routes. |
| treato-auth `packages/auth-client` | Schema change only | `openapi.json` regenerated: new optional request bodies, `403`/`429` on the three routes. Backward compatible: `code` is optional. |

Rollout order: ship the m-new change first or accept that removing a passkey in the mobile app
fails with a plain error until it ships. Removing a passkey is rare and is not a sign-in path.

## Observations (not changed here)

- The website's "sign out everywhere" BFF calls `DELETE ${AUTH_URL}/sessions`
  (`treato-website app/api/auth/sessions/route.ts:45`), but Treato ID serves `POST
  /sessions/revoke-all` (`crates/api/src/routes.rs:466`) and no `DELETE /sessions`. Worth checking
  against a running dev auth before relying on that button.
- ~~`POST /2fa/totp/setup` with the app already on accepts a code with no attempt cap.~~ Closed in
  the 3 Nov follow-up below.
- ~~A step-up code (`method: otp`) mints `mfa_change`.~~ Closed in the 3 Nov follow-up below: the
  founder chose factor-only, as GitHub's sudo mode.

## 3 Nov follow-up: sudo-mode minting and the TOTP setup cap

Date: 2026-11-03. Same branch, next commit. Source read; DB-backed tests pass locally; nothing
live-verified, not deployed.

**1. `mfa_change` and `passkey_change` are minted only by a passkey or the authenticator app.**
A code to the phone or inbox no longer mints them, the rule `factor_enrol` already followed. Reason:
whoever holds the phone or inbox (SIM swap, mailbox takeover) could otherwise mint the proof and
replace the backup codes, switch the app off or remove a passkey, which is exactly what the proof
exists to stop.

- `treato_common::mobile_auth::FACTOR_ONLY_STEP_UP_PURPOSES` = `factor_enrol`, `mfa_change`,
  `passkey_change` (new constant; not `ANCHORED_STEP_UP_PURPOSES`, which also demands an
  organization anchor and a `factor_not_anchored` check).
- Mint: `POST /account/step-up` with `method: "otp"` for one of them is
  `400 factor_proof_required` (the existing code and status `factor_enrol` gave; text: "Use your
  passkey or authenticator app to change your sign-in methods."), before any code is verified or
  sent. `method: "passkey"` and `method: "totp"` mint as before.
- Spend: `spend_account_proof_in` also refuses a proof of these purposes whose recorded method is
  not `passkey` or `totp` (a row with no method, or `otp`): `403 step_up_required`, the proof not
  spent. No mint route writes such a row; this holds the rule at the spending end (a proof
  written some other way, e.g. by Health's hosted step-up page, which records no method).
- `password_change` is **unchanged**: a code still mints it, and `POST /phone/password` still
  accepts it, because an account with only a phone or inbox has nothing else to prove with when it
  sets its first password. (`PUT /password` still takes the current password, not a proof.)
- The code-in-body path of `DELETE /2fa/totp` and `POST /2fa/backup/regenerate` (a current
  authenticator code or an unused backup code) is unchanged and is a factor, so it is allowed. A
  step-up with `method: "totp"` takes an authenticator code only, not a backup code (as before).
- Edge: an account whose only second factor is a passkey it no longer has can no longer remove that
  passkey with a code, and has no other passkey or app to remove it with. It is not stuck: the
  account recovery ladder clears passkeys (round 2, below), as it already cleared the app.
- Web (`web/src/lib/stepUpPurposes.ts` `FACTOR_ONLY`): the account page's confirm dialog no longer
  offers "SMS or email" for `mfa_change` and `passkey_change`.

**2. `POST /2fa/totp/setup` code guesses are capped.** With the app already on, the body code is
counted against the shared proof-attempt window (`reauth::count_proof_attempt`, ten per five
minutes per user) before it is checked; over it, `429`, even for the right code, and the secret is
not rotated. An empty code guesses nothing and stays an uncounted `409`. This is the cap
`DELETE /2fa/totp`, regenerate and step-up already use. `POST /2fa/totp/verify` (a bearer plus the
current code, on an account with the app on) has no cap either: noted, not changed here.

**Callers that mint these purposes today** (origin/main of each repository, 3 Nov 2026):

| Repository | Mints `mfa_change` / `passkey_change`? | Effect |
|---|---|---|
| treato-auth `web/src` | Yes, `MySecurity.tsx` via `ConfirmDialog stepUp=` (regenerate, passkey removal) | Still can: authenticator app or passkey. The dialog now hides "SMS or email" for them. An account with neither factor cannot reach these actions anyway (regenerate needs 2FA on; removal needs a passkey). |
| treato-m-new | No (no `/account/step-up` client at all) | Passkey removal already broke (above); it must mint with a passkey assertion. Nothing else changes. |
| treato-health | No. `src/lib/auth/types.ts` lists the purposes in its schema; the only call is `requestStepUpProof("revoke_other_sessions")` (`security-screen.tsx:82`) | None. Its hosted page could request these purposes, but its proofs record no method and now cannot be spent. |
| treato-website | No (no step-up call) | None. |
| treato-clinic | Only `clinic_records_export` by OTP (`src/lib/server/step-up.ts:6`) | None. |

The auth-client package reads `purpose` from the `403 step_up_required` body: the strings are
`mfa_change`, `passkey_change`, `password_change`, asserted per route in `factor_change_tests.rs`.

## Tests

Follow-up tests (same file, DB-backed): a code never mints `mfa_change` or `passkey_change`
(`400`), and `password_change` still goes to the code check; the authenticator app mints both and
its `mfa_change` proof regenerates the codes; a passkey assertion mints both and the
`passkey_change` proof removes the passkey; a proof with method `otp` or none is refused at
spend for both purposes (nothing changes); a first password still takes an `otp`-made
`password_change` proof; ten wrong codes on `POST /2fa/totp/setup`, then `429` (even for the right
code, secret unchanged); the current code still rotates the app. Run against the previous
handlers, `a_code_to_the_phone_or_inbox_never_mints_a_factor_change_proof`,
`a_factor_change_proof_not_made_by_a_passkey_or_the_app_is_not_spent` and
`guessing_the_code_on_totp_setup_is_capped` fail; the other new ones describe behaviour that
already held. `web/src/lib/stepUpPurposes.test.ts` (vitest) covers the dialog's method list.

Original tests: `crates/api/src/handlers/factor_change_tests.rs` (DB-backed, 16 tests). Run against `main`'s handlers,
12 of the first 15 failed (the other three describe behaviour that was already true); the 16th
(first password by proof) was added afterwards and was not run against `main`. All 16 pass now:
bearer alone → `403 step_up_required` with `purpose`; right proof → success, spent once; proof for
another purpose, another user, another session of the same user, expired, made up → `403`; two
concurrent requests with one proof → exactly one succeeds; a current TOTP code → success once
(replay refused); an unused backup code → success; wrong code → `401`; stale proof beside a good
code → `403`; passkey-only account → proof only; passkey removal: bearer alone, wrong purpose,
foreign proof, late proof → `403` and the passkey stays, right proof → `204`, not-found does not
spend the proof; first password by `password_change` proof.

## Round 2 (3 Nov 2026, review of 984e0b5)

Source read; DB-backed tests pass locally (counts in the commit message); nothing live-verified,
not deployed.

**1. Health passkey enrolment on an account that has a factor needs a `factor_enrol` proof.**
`POST /v1/security/passkey-enrollments` needed only a recent Health sign-in, so a SIM holder
(an SMS sign-in has no second step when the only factor is a passkey, `mfa_policy.rs`) could add a
passkey of their own, then mint `passkey_change`/`mfa_change` and strip the owner's factors. Now,
when the account has a passkey or the authenticator app, the start spends a `factor_enrol` proof
(bound to the Health session, passkey or app only) or answers `403 {"error": {"code":
"step_up_required", "purpose": "factor_enrol"}}`; a first factor still needs none. The spend
is recorded on the transaction (`factor_proven`); `POST /passkeys/enroll/finish` refuses a
transaction that has no `factor_proven` once the account has a factor (`403
existing_factor_sign_in_required`), so two starts made before a first factor existed cannot both
finish beside it.

**2. `factor_enrol` is spent like the other factor-change proofs.** `require_enrol_proof` used
the console guard's `spend_purpose`, which ignores the method that minted the proof and is off
when `console_step_up_required=false`. It now uses `spend_factor_change_proof` (always on, only a
`passkey` or `totp` proof), at passkey registration and TOTP setup. Health's hosted step-up
(`POST /v1/security/step-up`) writes proofs with no method, so it refuses every factor-only
purpose (`400 factor_proof_required`); use `POST /account/step-up` for them.

**3. The attempt counter is atomic.** `check_rate_limit` (every `check_email_rate_limit` and
`check_ip_rate_limit` caller, among them the proof-attempt window) read the window and then wrote
it back, so parallel guesses were all counted against the same old count. It now locks the key's
row (`INSERT ... ON CONFLICT DO NOTHING`, then `SELECT ... FOR UPDATE`, one transaction), so
exactly `max_attempts` of any burst pass. Tested with 30 parallel callers (10 allowed) and 30
parallel wrong codes at `DELETE /2fa/totp` (10 answered `401`, 20 `429`).

**4. Recovery clears passkeys.** The recovery ladder (`recovery_ladder.rs`) cleared only the
authenticator app. It now also removes every passkey, and the backup codes that went with them,
in the same transaction as the new password. Safeguards are the app's: an account with a passkey
or the app needs two different rungs (a phone or email verified over 7 days ago, backup codes made
over 7 days ago), each rung five tries an hour, every session signed out, an audit row per change
(`TotpDisabled`, `PasskeyRemoved`) and the account's address told. `/recovery/complete` answers
`passkeys_removed: true` when it removed any. A passkey account that has fewer than two usable
rungs (say only an email, and no backup codes) still cannot complete the ladder: the same limit an
account with the app has.

Smaller: `factor_proof_required` is a coded error (`{"error": "factor_proof_required", "message":
...}`); `DELETE /2fa/totp` takes no body at all with a proof; `POST /phone/password` lists `403
step_up_required`; the regenerate dialog on the account page also offers "Backup code" (the route
takes an unused backup code in its body); stale comments fixed.

Client changes: see the commit message / hand-off (Health app: mint `factor_enrol` through
`POST /account/step-up` before enrolling a second passkey; m-new: passkey removal still needs a
`passkey_change` proof).

## Round 3 (3 Nov 2026, second review of 5edb0af)

Source read; DB-backed tests pass locally (counts in the commit messages); nothing live-verified,
not deployed. Migrations 100 and 101 (this branch has 097 as its highest; `main` already ships 098
and 099, so these two are the next free numbers; renumber if another lane lands one first).

**N1. A pending authenticator secret is not a second factor until a proof was spent.**
`POST /2fa/totp/setup` on an account with no factor needs no proof, and the pending secret never
expired. After the owner added a passkey, someone signed in by SMS called `POST /2fa/totp/enable`
and the secret they held became a second factor. Now:

- Setup stores the pending secret dated (`users.totp_pending_at`) with whether it spent a
  `factor_enrol` proof (`totp_pending_proven`, migration 100).
- `UserStore::enable_totp` locks the row: the stored secret must be the verified one; a pending
  secret must be under 15 minutes old (older: dropped, `400`); with a passkey on the account it must
  have been set up with a proof, or the enable spends one now (`403 step_up_required`,
  `purpose: factor_enrol`). An app already on (a rotation being confirmed) needs nothing more.
- Adding a passkey drops a pending secret in the same transaction (`PasskeyStore::insert`).
- `POST /2fa/passkey/register/finish` mirrors Health's `factor_proven`: the start records that it
  spent a proof (`webauthn_reg_proven:<session>`), and the finish (`PasskeyStore::insert_checked`,
  user row locked) refuses a start that spent none when a passkey or the app is on now
  (`403 existing_factor_sign_in_required`).

**N4.** `POST /2fa/totp/setup` answers `403 {"error": "step_up_required", "message": ..., "purpose":
"factor_enrol"}`; an enrolment token keeps the code `existing_factor_sign_in_required`.

**N2. Recovery by phone code and email code holds the removal of the factors for 72 hours.**
Decision, founder 2026-11-03: "do what MNCs do" (Google, GitHub: the account is recovered, the
sign-in methods go only after a wait, with notices and a way to cancel). The recovery ladder let a
code to the phone plus a code to the inbox (a SIM swap and a mailbox takeover) reset the password
and strip passkeys, app and backup codes at once, handing the thief every factor.

- A recovery whose proofs include **no backup code** on an account with a passkey or the app: the
  password is reset (every session signed out) and a hold is placed (`recovery_factor_holds`,
  migration 101, one active per user, `execute_after` = now + 72 h). The passkeys, app and backup
  codes stay usable. `/recovery/complete` answers `factor_removal_held: true` and
  `factor_removal_at`; `authenticator_removed` and `passkeys_removed` are false.
- A recovery whose proofs include a **backup code** (a secret only the owner saved) removes the
  factors at once, as before. An account with no passkey and no app has nothing to hold.
- The rungs are counted again at `/recovery/complete` (N6c): a passkey or app added after the rungs
  were proven asks for two, so the token is refused (`400 invalid_token`, the password unchanged).
- Notices ([`recovery_hold::notify`]) when a recovery **starts** (`initiate`, only for an account
  with a passkey or the app), when its **first rung** is proven, and when the **hold is placed**:
  an e-mail to every address of the account with a "this was not me" link
  (`{base_url}/recover/cancel?token=...`), and an audit event that fires the `Security.Alert` hook
  (`Security.Recovery.Started`, `.FactorHold`, `.Cancelled`; `metadata.alert` is
  `recovery_started`, `recovery_factor_hold`, `recovery_cancelled`), which backendgo turns into a
  push to the person (by user id: see "Round 3, follow-ups"). Start and first-rung notices are sent at most once an hour each per
  account (the route is public).
- **Cancel:** any sign-in with a passkey (the write-back of a verified assertion,
  `persist_authenticated_passkey`) or an accepted authenticator code (`accept_totp_code`); the link
  (`POST /recovery/hold/cancel {token}`, public, one press on the web page, not a request on load);
  or the signed-in action (`GET /account/recovery-hold` for a banner, `POST
  /account/recovery-hold/cancel`). A cancel closes the hold, every open recovery attempt and the
  user's cancel tokens in one transaction and tells the owner. Cancelling only ever protects the
  factors, so any session of the account may do it.
- **Execution:** `recovery_hold::run_due` (worker, every 5 minutes) claims each due hold and removes
  the app, the passkeys and the backup codes in **one transaction** (`UserStore::execute_factor_hold`:
  the claim is `UPDATE ... WHERE cancelled_at IS NULL AND executed_at IS NULL AND execute_after <=
  now`, so a cancel that lands first wins and two workers cannot both run it). After the commit:
  every session signed out, `TotpDisabled` / `PasskeyRemoved` audit rows, and e-mails to the owner.
- **Not covered:** an SMS notice. The SMS provider (Message Central) is wired for verification codes
  only (`MessageCentralClient::send_otp`), with no free-text message, so no SMS can say "this was not
  me". A transactional template at the provider (and a `send_notice` on `SmsService`) is needed
  first; the phone is covered through the push and the e-mail. Open for the founder.

**N6.** A Health enrolment start retried with the same idempotency key finds its transaction before
it spends a proof (a key of another account is `invalid_request` and shows nothing); the hosted
finish claims the transaction first (`claim_security_finish`), so one start (one proof) adds one
passkey, and inserts through `insert_checked`.

**N5.** The attempt window keeps only the newest `max_attempts` timestamps; the count it returns
stops at `max_attempts + 1`.

Client changes: treato-health (hosted-page and app): nothing new for enrolment; a retried start now
returns the same transaction. Account/security screens of m-new and the website: show
`GET /account/recovery-hold` as a banner with a cancel button. backendgo: the `Security.Alert` push
needs text for the three new `metadata.alert` values. treato-auth `web`: `/recover/cancel` (new
page) and the 72-hour message on the recovery page's last step (both in this branch). The recovery
clients (`/recovery/complete` consumers: treato-auth web only today) read the new optional
`factor_removal_held` / `factor_removal_at`.

### Round 3, follow-ups (3 Nov 2026, fresh-context re-check of 06bf7b9)

- **The hold alert reaches the owner without any session.** The re-check feared the alert went to
  nobody because `complete_recovery` signs every session out before the hold is placed. It does
  not depend on sessions: the `Security.Alert` webhook names the account (`targets[0]` is the user
  id, `metadata.user_id`), and backendgo's receiver
  (`services/notification-service/authhooks/handler.go`) triggers Knock for that recipient id, so
  the push goes to the person's registered devices. A test records the event for the account after
  the sign-out. **What backendgo still needs:** `accountKinds` lists only `account_locked`,
  `many_ips_failed`, `signed_in_after_failures`, `password_breached` and `adaptive_signal`, so the
  three new kinds (`recovery_started`, `recovery_factor_hold`, `recovery_cancelled`) are
  acknowledged and **dropped** until they are added there (and the Knock workflow text covers them).
- **Nobody signs the owner out to silence the notices.** While a hold is active,
  `POST /sessions/revoke-all`, `DELETE /sessions/:id` of another session and Health's `DELETE
  /v1/sessions/:id` need a proof of purpose `session_revoke_held`
  (`FACTOR_ONLY_STEP_UP_PURPOSES`: only a passkey or the app mints it; a code to the phone or
  inbox, which is what the thief has, mints none). `403 step_up_required` with `purpose:
  session_revoke_held` (Health: `403 insufficient_assurance`). A caller's own session may always be
  signed out; with no hold nothing changes. The web Sessions page has no proof dialog for this yet:
  while a hold is active it shows the refusal, and cancelling the hold (sign in with the passkey or
  app, or the link) lifts it.
- **Enabling the app beside a passkey the stale read did not see** (`totp_enable`): when the locked
  row has a factor and `require_enrol_proof` had nothing to spend against (it read no factor), the
  enable is refused with `existing_factor_sign_in_required` instead of switching the app on.
- **Trusted devices** (which skip the second factor at `/login`) are cleared by
  `/recovery/complete` on the hold path and the immediate path (audit `DeviceRemoved`).
- **No cache, no start notice.** The once-an-hour limit of the start and first-rung notices lives in
  the cache; when it errors they are skipped (logged) rather than sent without limit on a public
  route. The hold notice needs no limit and still goes out.
- **Wording:** the notices say "Sign in with your passkey or authenticator app to stop it, or use
  the link in this email"; none points to a settings screen.
- **The cancel page** removes the token from the address (`history.replaceState`) after reading
  it, and `/recover/cancel` and `/recovery/hold/*` send `Referrer-Policy: no-referrer`.
