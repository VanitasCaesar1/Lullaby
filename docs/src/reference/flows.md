# Hosted sign-in flows

<!-- Generated from the flow definitions in web/src/flows/ by web/scripts/gen-flow-docs.mjs. Do not edit by hand: change the definitions, then run `npm run docs:flows` in web/. `npm run check:contracts` fails when this file is out of date. -->

The hosted sign-in pages run from flow definitions. A flow is a set of steps; each step says which server route it
calls, where each answer leads, and whether it survives a refresh. This page is the map: one diagram per flow, the
routes each one calls, and the cases where a step differs from the defaults. It is written for an operator reading
the counters ([Sign-in counters](../advanced/telemetry.md)) or a proxy log, and for a contributor changing a step.

## Reading a diagram

Each box is a step, written `family/name`. The arrows under it are the answers it maps: `-->` leads to a step in
square brackets or to an ending. A step that maps nothing for an answer follows the flow's default for it (listed under
each diagram), and if there is none it stays where it is and shows the answer's words.

- **Answers.** `ok` is a 2xx answer that completes the step. `requires_mfa`, `enrollment_required`,
  `password_change_required` and `mfa_prompt` are the other 2xx answers a sign-in can give. A refusal is its error
  code ([Error codes](./errors.md)). `method:<name>` and `view:<name>` are not server words: the first is the
  method an answer allows, the second a sub-view of a step.
- **Endings.** `signed_in` hands over to `finish`, the stage after the token. `continue(flow, step)` hands over to
  another flow. `redirected` leaves for another site: an organization's SSO, the app, the account pages.
  `cancelled` and `failed(code)` end the flow where the person is.
- **No access token before the second factor.** The server decides what a sign-in still needs, in a fixed order:
  every flow that gets `requires_mfa` or `enrollment_required` continues into `mfa`, and only then is a token
  issued and `finish` run.

## What every step does

These are the defaults. A step lists only its exceptions.

| Case | What happens |
|---|---|
| Refresh | Only `identify/identifier`, the waiting steps (a sign-in link was sent; an invitation) and the first step of a page that needs nothing but what the person types or the address still holds (the recovery pages' first steps, the device code) survive. Every other step needs the address, a code request or a short-lived token that the page no longer has, so it goes back to the sign-in start with "That took too long. Sign in again." A recovery step goes back to its page's first step with "That took too long. Start again."; the consent, device and setup pages start again from what their address or cookie still holds. |
| Back and Forward | Move between steps. A step that cannot be restored goes to its lost-state target by replacing the entry, so Back never returns to it. Leaving a flow's first step (identify, the page an emailed link opens) replaces its entry instead of adding one, so Back from the sign-in's first entry leaves the sign-in. |
| Back after the server accepted a step | Goes to the earlier step's lost-state target (for example, Back from the authenticator code does not return to the password). |
| A second tab | Each tab is independent. |
| A wrong code | Stays; shows the code's text; keeps the field focused. |
| A rate limit or a locked account | Shows the code's text with a countdown from `retry_after`; the submit is off until it ends. The countdown is announced when it starts and at 10 seconds. |
| A network failure | Keeps what was typed; shows the network message; allows a retry. |
| A step change | Focus moves to the new step's heading, Back and Forward included. |
| An ending that leaves | Uses `location.replace`, so Back from the app does not re-enter a finished sign-in. |

The browser keeps `{ v, flow, step }` for each step and nothing else: no address, no token. After an upgrade, an
unknown `v`, flow or step restarts the flow.

## Page ids

The page id is public: it is `data-lx-page` on the element that carries `data-lx-part="root"`, so custom CSS can
scope a part to one page (`[data-lx-page="sign-in"] [data-lx-part="panel"]`; see [Branding](../advanced/branding.md)).
The step id is internal (`data-lx-step` on the card, for the browser suite) and may change in any release.

| Page id | Flows that carry it |
|---|---|
| `sign-in` | `identify`, `sign-in`, `sso-return` |
| `sign-up` | `sign-up` |
| `recovery` | `recovery` |
| `mfa` | `mfa` |
| `device` | `device` |
| `consent` | `consent` |
| `org-setup` | `org-setup` |
| `invitation` | `invitation` |
| `magic-link` | `magic-link` |
| `signed-out` | none yet |

The `mfa` page id is set while the `mfa` flow runs, on whichever page hosts it. `signed-out` is reserved.

## identify

**Page id:** `sign-in`. **Starts at:** `identify/identifier`.

```text
+---------------------+
| identify/identifier |
+---------------------+
    method:password          -->  continue(sign-in, sign-in/password)
    method:phone-password    -->  continue(sign-in, sign-in/phone-password)
    method:email-code        -->  continue(sign-in, sign-in/email-code)
    method:sms-code          -->  continue(sign-in, sign-in/sms-code)
    method:passkey           -->  continue(sign-in, sign-in/passkey)
    method:ldap              -->  continue(sign-in, sign-in/ldap)
    method:sso-choice        -->  continue(sign-in, sign-in/sso-choice)
    method:sso-organization  -->  continue(sign-in, sign-in/sso-organization)
    method:sso-redirect      -->  redirected
    method:sign-up-code      -->  continue(sign-up, sign-up/email-code)
    method:sign-up-password  -->  continue(sign-up, sign-up/password)
    sso_required             -->  redirected
```

Where an outcome a step does not map goes (the flow's default):

- `ok` leads to `signed_in`
- `mfa_prompt` leads to `signed_in`
- `requires_mfa` leads to `continue(mfa, mfa/challenge)`
- `enrollment_required` leads to `continue(mfa, mfa/enroll)`
- `password_change_required` leads to `continue(sign-in, sign-in/change-password)`
- `sso_required` leads to `redirected`

| Step | Screen | Server calls | Survives a refresh | After a refresh, Back or Forward it cannot restore |
|---|---|---|---|---|
| `identify/identifier` | yes | `POST /identify`<br>`POST /login/passkey/start`<br>`POST /login/passkey/finish`<br>`POST /sso/:org_slug/start` | yes | none |

When the server asks for the security check (`captcha_required`), these steps run their call once more with the widget's token: `identify/identifier`.

Where a step differs from the defaults above:

| Step | Case | What happens |
|---|---|---|
| `identify/identifier` | A wrong address | Stay; the step shows its own hint ("Did you mean ...?") and keeps the address. |
| `identify/identifier` | An address on an SSO domain | Only SSO: leaves for the organization at once. SSO and other methods: `sign-in/sso-choice`. |
| `identify/identifier` | Passkey autofill | Runs while the field shows; a passkey chosen there finishes the sign-in without a typed address. |
| `identify/identifier` | The security check | The call goes without a token first; the server asks for one only once this client has asked about many addresses. |

## sign-in

**Page id:** `sign-in`. **Starts at:** `sign-in/password`.

```text
+------------------+
| sign-in/password |
+------------------+
    method:email-code  -->  [sign-in/email-code]
    method:sms-code    -->  [sign-in/sms-code]
    method:passkey     -->  [sign-in/passkey]
    password_expired   -->  redirected

+------------------------+
| sign-in/phone-password |
+------------------------+
    method:email-code  -->  [sign-in/email-code]
    method:sms-code    -->  [sign-in/sms-code]
    method:passkey     -->  [sign-in/passkey]
    password_expired   -->  redirected

+--------------------+
| sign-in/email-code |
+--------------------+
    method:password         -->  [sign-in/password]
    method:phone-password   -->  [sign-in/phone-password]
    method:passkey          -->  [sign-in/passkey]
    method:magic-link-sent  -->  [sign-in/magic-link-sent]
    method:name             -->  continue(sign-up, sign-up/name)

+------------------+
| sign-in/sms-code |
+------------------+
    method:password         -->  [sign-in/password]
    method:phone-password   -->  [sign-in/phone-password]
    method:passkey          -->  [sign-in/passkey]
    method:magic-link-sent  -->  [sign-in/magic-link-sent]
    method:name             -->  continue(sign-up, sign-up/name)

+-----------------+
| sign-in/passkey |
+-----------------+
    method:email-code      -->  [sign-in/email-code]
    method:sms-code        -->  [sign-in/sms-code]
    method:password        -->  [sign-in/password]
    method:phone-password  -->  [sign-in/phone-password]
    cancelled              -->  [identify/identifier]

+--------------+
| sign-in/ldap |
+--------------+
    (the flow's defaults only)

+--------------------+
| sign-in/sso-choice |
+--------------------+
    method:password          -->  [sign-in/password]
    method:phone-password    -->  [sign-in/phone-password]
    method:email-code        -->  [sign-in/email-code]
    method:sms-code          -->  [sign-in/sms-code]
    method:passkey           -->  [sign-in/passkey]
    method:sso-organization  -->  [sign-in/sso-organization]
    method:sso-redirect      -->  redirected

+--------------------------+
| sign-in/sso-organization |
+--------------------------+
    method:sso-redirect  -->  redirected

+-------------------------+
| sign-in/change-password |
+-------------------------+
    method:password          -->  [sign-in/password]
    password_change_expired  -->  [identify/identifier]

+-------------------------+
| sign-in/magic-link-sent |
+-------------------------+
    method:email-code  -->  [sign-in/email-code]
```

Where an outcome a step does not map goes (the flow's default):

- `ok` leads to `signed_in`
- `mfa_prompt` leads to `signed_in`
- `requires_mfa` leads to `continue(mfa, mfa/challenge)`
- `enrollment_required` leads to `continue(mfa, mfa/enroll)`
- `password_change_required` leads to `[sign-in/change-password]`
- `sso_required` leads to `redirected`

| Step | Screen | Server calls | Survives a refresh | After a refresh, Back or Forward it cannot restore |
|---|---|---|---|---|
| `sign-in/password` | yes | `POST /login` | no | `identify/identifier`, with the notice |
| `sign-in/phone-password` | yes | `POST /login/phone` | no | `identify/identifier`, with the notice |
| `sign-in/email-code` | yes | `POST /email/otp/send`<br>`POST /email/otp/verify`<br>`POST /magic-link/send` | no | `identify/identifier`, with the notice |
| `sign-in/sms-code` | yes | `POST /otp/send`<br>`POST /phone/otp/verify` | no | `identify/identifier`, with the notice |
| `sign-in/passkey` | yes | `POST /login/passkey/start`<br>`POST /login/passkey/finish` | no | `identify/identifier`, with the notice |
| `sign-in/ldap` | yes | `POST /login/ldap` | no | `identify/identifier`, with the notice |
| `sign-in/sso-choice` | yes | `POST /sso/:org_slug/start` | no | `identify/identifier`, with the notice |
| `sign-in/sso-organization` | yes | `POST /sso/:org_slug/start` | no | `identify/identifier`, with the notice |
| `sign-in/change-password` | yes | `POST /login/password-change`<br>`POST /login`<br>`POST /login/phone` | no | `identify/identifier`, with the notice |
| `sign-in/magic-link-sent` | yes | none | yes | none |

When the server asks for the security check (`captcha_required`), these steps run their call once more with the widget's token: `sign-in/password`, `sign-in/phone-password`, `sign-in/email-code`, `sign-in/sms-code`, `sign-in/change-password`.

`sign-in/email-code`: another code can be asked for 30 seconds after the last was sent.

`sign-in/sms-code`: another code can be asked for 30 seconds after the last was sent.

These steps show the countdown from `retry_after` after a rate limit or a locked account, in place of the default text: `sign-in/password`, `sign-in/phone-password`.

Where a step differs from the defaults above:

| Step | Case | What happens |
|---|---|---|
| `sign-in/password` | account_locked | Stay; "Account locked." with a countdown from `retry_after`; submit is off until it ends. |
| `sign-in/password` | rate_limited | Stay; "Too many attempts." with a countdown from `retry_after`; submit is off until it ends. |
| `sign-in/password` | password_expired | Leaves for the password reset page. |
| `sign-in/phone-password` | account_locked | Stay; "Account locked." with a countdown from `retry_after`; submit is off until it ends. |
| `sign-in/phone-password` | rate_limited | Stay; "Too many attempts." with a countdown from `retry_after`; submit is off until it ends. |
| `sign-in/phone-password` | password_expired | Leaves for the password reset page. |
| `sign-in/email-code` | invalid_code | Stay; the code field is cleared and keeps focus. |
| `sign-in/email-code` | code_expired | Stay; "Resend" asks for a new code. |
| `sign-in/sms-code` | invalid_code | Stay; the code field is cleared and keeps focus. |
| `sign-in/sms-code` | code_expired | Stay; "Resend" asks for a new code. |
| `sign-in/passkey` | The person cancels the browser prompt | Stay; "Try again" asks for the passkey again. |
| `sign-in/sso-organization` | Today's `sso` step | The person types an organization's identifier. |
| `sign-in/change-password` | password_change_expired | Lost state: back to identify with the error's text. |
| `sign-in/change-password` | After the change | Signs in with the new password at once, so the second-factor rules apply. |
| `sign-in/magic-link-sent` | Refresh | Survives: the step needs no secret. The link itself was sent by `sign-in/email-code`. |
| `sign-in/magic-link-sent` | Resend | Back to the code step and ask again: the security check widget lives there. |

## sign-up

**Page id:** `sign-up`. **Starts at:** `sign-up/email-code`.

```text
+------------------+
| sign-up/password |
+------------------+
    ok  -->  [sign-up/email-code]

+--------------------+
| sign-up/email-code |
+--------------------+
    method:name  -->  [sign-up/name]

+--------------+
| sign-up/name |
+--------------+
    (the flow's defaults only)
```

Where an outcome a step does not map goes (the flow's default):

- `ok` leads to `signed_in`
- `mfa_prompt` leads to `signed_in`
- `requires_mfa` leads to `continue(mfa, mfa/challenge)`
- `enrollment_required` leads to `continue(mfa, mfa/enroll)`
- `password_change_required` leads to `continue(sign-in, sign-in/change-password)`
- `sso_required` leads to `redirected`

| Step | Screen | Server calls | Survives a refresh | After a refresh, Back or Forward it cannot restore |
|---|---|---|---|---|
| `sign-up/password` | yes | `POST /register/email/start` | no | `identify/identifier`, with the notice |
| `sign-up/email-code` | yes | `POST /register/email/start`<br>`POST /register/email/verify`<br>`POST /register/email/password`<br>`POST /register/email/complete`<br>`POST /email/otp/send`<br>`POST /email/otp/verify` | no | `identify/identifier`, with the notice |
| `sign-up/name` | yes | `PUT /profile` | no | `identify/identifier`, with the notice |

When the server asks for the security check (`captcha_required`), these steps run their call once more with the widget's token: `sign-up/password`, `sign-up/email-code`.

`sign-up/email-code`: another code can be asked for 30 seconds after the last was sent.

Where a step differs from the defaults above:

| Step | Case | What happens |
|---|---|---|
| `sign-up/password` | password_policy | Stay; the policy's rules show one per line. |
| `sign-up/email-code` | A passwordless client | Sends the code itself and, for a new address, asks for the name afterwards (`sign-up/name`). |

## mfa

**Page id:** `mfa`. **Starts at:** `mfa/challenge`.

```text
+---------------+
| mfa/challenge |
+---------------+
    mfa_expired            -->  [identify/identifier]
    mfa_attempts_exceeded  -->  [identify/identifier]
    method:backup-code     -->  [mfa/backup-code]

+-----------------+
| mfa/backup-code |
+-----------------+
    mfa_expired            -->  [identify/identifier]
    mfa_attempts_exceeded  -->  [identify/identifier]
    method:totp            -->  [mfa/challenge]

+------------+
| mfa/enroll |
+------------+
    mfa_expired            -->  [identify/identifier]
    mfa_attempts_exceeded  -->  [identify/identifier]
    method:identify        -->  [identify/identifier]
    method:sso-redirect    -->  redirected
```

Where an outcome a step does not map goes (the flow's default):

- `ok` leads to `signed_in`
- `mfa_prompt` leads to `signed_in`
- `requires_mfa` leads to `continue(mfa, mfa/challenge)`
- `enrollment_required` leads to `continue(mfa, mfa/enroll)`
- `password_change_required` leads to `continue(sign-in, sign-in/change-password)`
- `sso_required` leads to `redirected`

| Step | Screen | Server calls | Survives a refresh | After a refresh, Back or Forward it cannot restore |
|---|---|---|---|---|
| `mfa/challenge` | yes | `POST /login/mfa`<br>`POST /login/mfa/passkey/start`<br>`POST /login/mfa/passkey/finish` | no | `identify/identifier`, with the notice |
| `mfa/backup-code` | yes | `POST /login/mfa`<br>`POST /login/mfa/passkey/start`<br>`POST /login/mfa/passkey/finish` | no | `identify/identifier`, with the notice |
| `mfa/enroll` | yes | `POST /2fa/totp/setup`<br>`POST /2fa/totp/enable`<br>`POST /2fa/passkey/register/start`<br>`POST /2fa/passkey/register/finish`<br>`POST /login/mfa`<br>`POST /login/mfa/passkey/start`<br>`POST /login/mfa/passkey/finish`<br>`POST /sso/:org_slug/start` | no | `identify/identifier`, with the notice |

Where a step differs from the defaults above:

| Step | Case | What happens |
|---|---|---|
| `mfa/challenge` | invalid_code | Stay; the code field is cleared and keeps focus. |
| `mfa/challenge` | mfa_expired | Lost state: back to identify with "That took too long. Sign in again.". |
| `mfa/challenge` | mfa_attempts_exceeded | Lost state: back to identify with "That took too long. Sign in again.". |
| `mfa/challenge` | A passkey among the factors | Offered first, once; cancelling falls back to the code. |
| `mfa/challenge` | Back | Goes to the earlier step's lost-state target (identify, with the notice): the server took that step. |
| `mfa/backup-code` | invalid_code | Stay; the field keeps what was typed. |
| `mfa/enroll` | An SSO organization | Adds the factor, shows the backup codes, then ends `redirected` at the organization's sign-in. |
| `mfa/enroll` | The enrolment token is gone (401) | Lost state: back to identify with "Your session ended". |
| `mfa/enroll` | existing_factor_sign_in_required | Lost state: back to identify, saying to sign in with the factor the account has. |

## magic-link

**Page id:** `magic-link`. **Starts at:** `magic-link/verify`.

```text
+-------------------+
| magic-link/verify |
+-------------------+
    invalid_or_expired_link  -->  failed(invalid_or_expired_link)
```

Where an outcome a step does not map goes (the flow's default):

- `ok` leads to `signed_in`
- `mfa_prompt` leads to `signed_in`
- `requires_mfa` leads to `continue(mfa, mfa/challenge)`
- `enrollment_required` leads to `continue(mfa, mfa/enroll)`
- `password_change_required` leads to `continue(sign-in, sign-in/change-password)`
- `sso_required` leads to `redirected`

| Step | Screen | Server calls | Survives a refresh | After a refresh, Back or Forward it cannot restore |
|---|---|---|---|---|
| `magic-link/verify` | yes | `POST /magic-link/verify`<br>`POST /web/session` | no | `magic-link/verify` |

Where a step differs from the defaults above:

| Step | Case | What happens |
|---|---|---|
| `magic-link/verify` | No parked request | Signs in here and shows "go back to the device where you started" (the page, not a step). |
| `magic-link/verify` | invalid_or_expired_link | Ends `failed`; the page shows the error and a way back to sign in. |

## sso-return

**Page id:** `sign-in`. **Starts at:** `sso-return/finish`.

```text
+-------------------+
| sso-return/finish |
+-------------------+
    method:confirm         -->  redirected
    method:confirm-portal  -->  [sso-return/confirm]

+--------------------+
| sso-return/confirm |
+--------------------+
    (the flow's defaults only)
```

Where an outcome a step does not map goes (the flow's default):

- `ok` leads to `signed_in`
- `mfa_prompt` leads to `signed_in`
- `requires_mfa` leads to `continue(mfa, mfa/challenge)`
- `enrollment_required` leads to `continue(mfa, mfa/enroll)`
- `password_change_required` leads to `continue(sign-in, sign-in/change-password)`
- `sso_required` leads to `redirected`

| Step | Screen | Server calls | Survives a refresh | After a refresh, Back or Forward it cannot restore |
|---|---|---|---|---|
| `sso-return/finish` | yes | `POST /sso/handoff` | no | `sso-return/finish` |
| `sso-return/confirm` | yes | none | no | `identify/identifier`, with the notice |

Where a step differs from the defaults above:

| Step | Case | What happens |
|---|---|---|
| `sso-return/finish` | #p= (a first-link proof) | Passed on to the confirm page; ends `redirected`. |
| `sso-return/finish` | handoff_other_tab | Stays with "Sign-in finished in another tab" and a way to sign in again here. |
| `sso-return/finish` | invalid_handoff | Stays with the page's words for the code and a way to sign in again. |
| `sso-return/confirm` | Started at the organization's portal | Nothing happens until the person says so; says when it would replace another account. |

## invitation

**Page id:** `invitation`. **Starts at:** `invitation/accept`.

```text
+-------------------+
| invitation/accept |
+-------------------+
    method:sign-in  -->  redirected
    ok              -->  redirected
```

| Step | Screen | Server calls | Survives a refresh | After a refresh, Back or Forward it cannot restore |
|---|---|---|---|---|
| `invitation/accept` | yes | `POST /organizations/invitations/:token/accept`<br>`POST /switch-org` | yes | none |

Where a step differs from the defaults above:

| Step | Case | What happens |
|---|---|---|
| `invitation/accept` | Signed out | Parks the token and sends the person to sign in; `pendingInvitePath()` brings them back here. |

## finish

**Page id:** none of its own; it takes the calling page's (the page of the flow that ended `signed_in`). **Starts at:** `finish/passkey-nudge`.
It refuses to start without an access token.

```text
+-----------------------------------+
| finish/passkey-nudge  (no screen) |
+-----------------------------------+
    ok  -->  [finish/return]

+----------------------------+
| finish/return  (no screen) |
+----------------------------+
    ok                -->  redirected
    consent_required  -->  [finish/consent]
    terms_required    -->  [finish/terms]

+--------------+
| finish/terms |
+--------------+
    ok  -->  [finish/return]

+-----------------------------+
| finish/consent  (no screen) |
+-----------------------------+
    ok  -->  redirected

(entered by `signed_in` from every other flow, with an access token)
```

| Step | Screen | Server calls | Survives a refresh | After a refresh, Back or Forward it cannot restore |
|---|---|---|---|---|
| `finish/passkey-nudge` | no | `GET /2fa/passkeys`<br>`POST /2fa/passkey/register/start`<br>`POST /2fa/passkey/register/finish` | no | `identify/identifier`, with the notice |
| `finish/return` | no | `POST /authorize`<br>`POST /web/session` | no | `identify/identifier`, with the notice |
| `finish/terms` | yes | `GET /account/legal/pending`<br>`POST /account/consents` | no | `identify/identifier`, with the notice |
| `finish/consent` | no | `POST /authorize/consent` | no | `identify/identifier`, with the notice |

Where a step differs from the defaults above:

| Step | Case | What happens |
|---|---|---|
| `finish/passkey-nudge` | Any failure | Skipped: the nudge never blocks a sign-in. |
| `finish/return` | terms_required | Shows `finish/terms`; no pre-check is made. |
| `finish/terms` | Reached | Only from a `terms_required` refusal of `POST /authorize`; accepting runs `finish/return` again. |
| `finish/consent` | The call | Made by the consent page this step opens (it moves onto definitions in Phase 5). |

## recovery

**Page id:** `recovery`. **Starts at:** `recovery/identify`, or, for another page, `recovery/email-request`, `recovery/email-password`, `recovery/phone-number`, `recovery/cancel`.

```text
+------------------------+
| recovery/email-request |
+------------------------+
    ok  -->  [recovery/email-sent]

+---------------------+
| recovery/email-sent |
+---------------------+
    (the flow's defaults only)

+-------------------------+
| recovery/email-password |
+-------------------------+
    ok  -->  [recovery/email-done]

+---------------------+
| recovery/email-done |
+---------------------+
    (the flow's defaults only)

+-----------------------+
| recovery/phone-number |
+-----------------------+
    ok  -->  [recovery/phone-code]

+---------------------+
| recovery/phone-code |
+---------------------+
    ok  -->  [recovery/phone-password]

+-------------------------+
| recovery/phone-password |
+-------------------------+
    ok  -->  [recovery/phone-done]

+---------------------+
| recovery/phone-done |
+---------------------+
    (the flow's defaults only)

+-------------------+
| recovery/identify |
+-------------------+
    ok  -->  [recovery/choose]

+-----------------+
| recovery/choose |
+-----------------+
    ok  -->  [recovery/code]

+---------------+
| recovery/code |
+---------------+
    ok          -->  [recovery/password]
    view:more   -->  [recovery/choose]
    view:other  -->  [recovery/choose]

+-------------------+
| recovery/password |
+-------------------+
    ok  -->  [recovery/done]

+---------------+
| recovery/done |
+---------------+
    (the flow's defaults only)

+-----------------+
| recovery/cancel |
+-----------------+
    ok  -->  [recovery/cancelled]

+--------------------+
| recovery/cancelled |
+--------------------+
    (the flow's defaults only)
```

| Step | Screen | Server calls | Survives a refresh | After a refresh, Back or Forward it cannot restore |
|---|---|---|---|---|
| `recovery/email-request` | yes | `POST /password/reset/request` | yes | none |
| `recovery/email-sent` | yes | none | no | `recovery/email-request`, with the notice |
| `recovery/email-password` | yes | `POST /password/reset/:token` | yes | none |
| `recovery/email-done` | yes | none | no | `recovery/email-password` |
| `recovery/phone-number` | yes | `POST /reset-password/initiate` | yes | none |
| `recovery/phone-code` | yes | none | no | `recovery/phone-number`, with the notice |
| `recovery/phone-password` | yes | `POST /reset-password/complete` | no | `recovery/phone-number`, with the notice |
| `recovery/phone-done` | yes | none | no | `recovery/phone-number` |
| `recovery/identify` | yes | `POST /recovery/initiate` | yes | none |
| `recovery/choose` | yes | `POST /recovery/send` | no | `recovery/identify`, with the notice |
| `recovery/code` | yes | `POST /recovery/send`<br>`POST /recovery/verify` | no | `recovery/identify`, with the notice |
| `recovery/password` | yes | `POST /recovery/complete` | no | `recovery/identify`, with the notice |
| `recovery/done` | yes | none | no | `recovery/identify` |
| `recovery/cancel` | yes | `POST /recovery/hold/cancel` | no | `recovery/cancel` |
| `recovery/cancelled` | yes | none | no | `recovery/cancel` |

When the server asks for the security check (`captcha_required`), these steps run their call once more with the widget's token: `recovery/email-request`, `recovery/phone-number`, `recovery/identify`, `recovery/choose`, `recovery/code`.

Where a step differs from the defaults above:

| Step | Case | What happens |
|---|---|---|
| `recovery/email-request` | The answer | The same whether or not the address has an account: "Check your email". |
| `recovery/email-password` | The link | Its token is in the address, so a refresh shows the form again; a spent or wrong one is refused with its words. |
| `recovery/phone-code` | The code | Not checked here: it travels with the new password, so a wrong one is refused at the next step. |
| `recovery/identify` | The security check | The call goes without a token first; the server asks for one only once this client has asked about many identifiers. |
| `recovery/choose` | A backup code | Sends nothing: goes straight to the code. |
| `recovery/code` | invalid_code | Stay, with the words that say to check the code or try another way. |
| `recovery/code` | invalid_token | Stay, with "This recovery has expired. Start again." |
| `recovery/code` | Other ways | Goes to `recovery/choose` with the attempt kept (the way chosen sent its code, so that step is not one Back can return to). |
| `recovery/code` | A second way is needed | An account with an authenticator app or a passkey needs two different ways: the first goes back to `recovery/choose` without the way it proved. |
| `recovery/cancel` | No token | The token leaves the address as soon as it is read, so a refresh finds none and says the link is incomplete. |

## consent

**Page id:** `consent`. **Starts at:** `consent/load`.

```text
+--------------+
| consent/load |
+--------------+
    ok          -->  [consent/ask]
    view:error  -->  [consent/error]

+-------------+
| consent/ask |
+-------------+
    ok  -->  redirected

+---------------+
| consent/error |
+---------------+
    (the flow's defaults only)
```

| Step | Screen | Server calls | Survives a refresh | After a refresh, Back or Forward it cannot restore |
|---|---|---|---|---|
| `consent/load` | yes | `GET /branding` | no | `consent/load` |
| `consent/ask` | yes | `POST /authorize/consent` | no | `consent/load` |
| `consent/error` | yes | none | no | `consent/load` |

Where a step differs from the defaults above:

| Step | Case | What happens |
|---|---|---|
| `consent/ask` | Refused (401) | Leaves to sign in again with this request: to the app's sign-in when it held the token, else the hosted sign-in with a way back here. |
| `consent/ask` | Any other refusal | Stay; the server's words, or "Couldn't send your answer to the app". |

## device

**Page id:** `device`. **Starts at:** `device/code`.

```text
+-------------+
| device/code |
+-------------+
    ok  -->  [device/approve]

+----------------+
| device/approve |
+----------------+
    ok           -->  [device/connected]
    view:denied  -->  [device/denied]

+------------------+
| device/connected |
+------------------+
    (the flow's defaults only)

+---------------+
| device/denied |
+---------------+
    (the flow's defaults only)
```

| Step | Screen | Server calls | Survives a refresh | After a refresh, Back or Forward it cannot restore |
|---|---|---|---|---|
| `device/code` | yes | `GET /device/status` | yes | none |
| `device/approve` | yes | `POST /device/authorize` | no | `device/code` |
| `device/connected` | yes | none | no | `device/code` |
| `device/denied` | yes | none | no | `device/code` |

Where a step differs from the defaults above:

| Step | Case | What happens |
|---|---|---|
| `device/code` | A code the server does not know | Stay; the server's words, or "Couldn't find that code", and the code stays in the field. |
| `device/approve` | Refused (401) | Leaves to sign in, and comes back to `/device?code=` with the code. |

## org-setup

**Page id:** `org-setup`. **Starts at:** `org-setup/open`.

```text
+----------------+
| org-setup/open |
+----------------+
    view:domain      -->  [org-setup/domain]
    view:connection  -->  [org-setup/connection]
    view:test        -->  [org-setup/test]
    view:submit      -->  [org-setup/submit]
    view:directory   -->  [org-setup/directory]
    view:finish      -->  [org-setup/finish]
    view:code        -->  [org-setup/code]
    view:gone        -->  [org-setup/gone]

+----------------+
| org-setup/code |
+----------------+
    view:domain      -->  [org-setup/domain]
    view:connection  -->  [org-setup/connection]
    view:test        -->  [org-setup/test]
    view:submit      -->  [org-setup/submit]
    view:directory   -->  [org-setup/directory]
    view:finish      -->  [org-setup/finish]

+------------------+
| org-setup/domain |
+------------------+
    view:domain      -->  [org-setup/domain]
    view:connection  -->  [org-setup/connection]
    view:test        -->  [org-setup/test]
    view:submit      -->  [org-setup/submit]
    view:directory   -->  [org-setup/directory]
    view:finish      -->  [org-setup/finish]

+----------------------+
| org-setup/connection |
+----------------------+
    view:domain      -->  [org-setup/domain]
    view:connection  -->  [org-setup/connection]
    view:test        -->  [org-setup/test]
    view:submit      -->  [org-setup/submit]
    view:directory   -->  [org-setup/directory]
    view:finish      -->  [org-setup/finish]

+----------------+
| org-setup/test |
+----------------+
    view:domain      -->  [org-setup/domain]
    view:connection  -->  [org-setup/connection]
    view:test        -->  [org-setup/test]
    view:submit      -->  [org-setup/submit]
    view:directory   -->  [org-setup/directory]
    view:finish      -->  [org-setup/finish]

+------------------+
| org-setup/submit |
+------------------+
    view:domain      -->  [org-setup/domain]
    view:connection  -->  [org-setup/connection]
    view:test        -->  [org-setup/test]
    view:submit      -->  [org-setup/submit]
    view:directory   -->  [org-setup/directory]
    view:finish      -->  [org-setup/finish]

+---------------------+
| org-setup/directory |
+---------------------+
    view:domain      -->  [org-setup/domain]
    view:connection  -->  [org-setup/connection]
    view:test        -->  [org-setup/test]
    view:submit      -->  [org-setup/submit]
    view:directory   -->  [org-setup/directory]
    view:finish      -->  [org-setup/finish]

+------------------+
| org-setup/finish |
+------------------+
    view:domain      -->  [org-setup/domain]
    view:connection  -->  [org-setup/connection]
    view:test        -->  [org-setup/test]
    view:submit      -->  [org-setup/submit]
    view:directory   -->  [org-setup/directory]
    view:finish      -->  [org-setup/finish]
    ok               -->  [org-setup/done]

+----------------+
| org-setup/done |
+----------------+
    (the flow's defaults only)

+----------------+
| org-setup/gone |
+----------------+
    (the flow's defaults only)
```

| Step | Screen | Server calls | Survives a refresh | After a refresh, Back or Forward it cannot restore |
|---|---|---|---|---|
| `org-setup/open` | yes | `GET /setup/state` | no | `org-setup/open` |
| `org-setup/code` | yes | `POST /setup/open`<br>`POST /setup/verify`<br>`GET /setup/state` | no | `org-setup/open` |
| `org-setup/domain` | yes | `POST /setup/domains`<br>`POST /setup/domains/:id/verify`<br>`DELETE /setup/domains/:id`<br>`GET /setup/state` | no | `org-setup/open` |
| `org-setup/connection` | yes | `POST /setup/sso/saml`<br>`POST /setup/sso/oidc`<br>`POST /setup/sso/saml/prepare`<br>`GET /setup/state` | no | `org-setup/open` |
| `org-setup/test` | yes | `POST /setup/sso/tests`<br>`GET /setup/state` | no | `org-setup/open` |
| `org-setup/submit` | yes | `POST /setup/sso/draft/submit`<br>`DELETE /setup/sso/draft`<br>`GET /setup/state` | no | `org-setup/open` |
| `org-setup/directory` | yes | `POST /setup/scim/directory`<br>`POST /setup/scim/tokens`<br>`DELETE /setup/scim/tokens/:id`<br>`POST /setup/fresh-code`<br>`POST /setup/fresh-code/verify`<br>`GET /setup/state` | no | `org-setup/open` |
| `org-setup/finish` | yes | `POST /setup/complete`<br>`GET /setup/state` | no | `org-setup/open` |
| `org-setup/done` | yes | none | no | `org-setup/open` |
| `org-setup/gone` | yes | none | no | `org-setup/open` |

Where a step differs from the defaults above:

| Step | Case | What happens |
|---|---|---|
| `org-setup/open` | A refresh | The cookie is the session, so the portal opens again at its first step; the token is gone from the address, so without a session the link "doesn't work". |
| `org-setup/code` | A wrong code | Stay; the portal's words for it, and the field is emptied. |
| `org-setup/test` | Start the test | Leaves for the identity provider and returns to `/org-setup/test`, which opens this step. |

## Routes by flow

Every server route the flows call, from the steps' definitions.

| Route | Flows |
|---|---|
| `DELETE /setup/domains/:id` | `org-setup` |
| `DELETE /setup/scim/tokens/:id` | `org-setup` |
| `DELETE /setup/sso/draft` | `org-setup` |
| `GET /2fa/passkeys` | `finish` |
| `GET /account/legal/pending` | `finish` |
| `GET /branding` | `consent` |
| `GET /device/status` | `device` |
| `GET /setup/state` | `org-setup` |
| `POST /2fa/passkey/register/finish` | `mfa`, `finish` |
| `POST /2fa/passkey/register/start` | `mfa`, `finish` |
| `POST /2fa/totp/enable` | `mfa` |
| `POST /2fa/totp/setup` | `mfa` |
| `POST /account/consents` | `finish` |
| `POST /authorize` | `finish` |
| `POST /authorize/consent` | `finish`, `consent` |
| `POST /device/authorize` | `device` |
| `POST /email/otp/send` | `sign-in`, `sign-up` |
| `POST /email/otp/verify` | `sign-in`, `sign-up` |
| `POST /identify` | `identify` |
| `POST /login` | `sign-in` |
| `POST /login/ldap` | `sign-in` |
| `POST /login/mfa` | `mfa` |
| `POST /login/mfa/passkey/finish` | `mfa` |
| `POST /login/mfa/passkey/start` | `mfa` |
| `POST /login/passkey/finish` | `identify`, `sign-in` |
| `POST /login/passkey/start` | `identify`, `sign-in` |
| `POST /login/password-change` | `sign-in` |
| `POST /login/phone` | `sign-in` |
| `POST /magic-link/send` | `sign-in` |
| `POST /magic-link/verify` | `magic-link` |
| `POST /organizations/invitations/:token/accept` | `invitation` |
| `POST /otp/send` | `sign-in` |
| `POST /password/reset/:token` | `recovery` |
| `POST /password/reset/request` | `recovery` |
| `POST /phone/otp/verify` | `sign-in` |
| `POST /recovery/complete` | `recovery` |
| `POST /recovery/hold/cancel` | `recovery` |
| `POST /recovery/initiate` | `recovery` |
| `POST /recovery/send` | `recovery` |
| `POST /recovery/verify` | `recovery` |
| `POST /register/email/complete` | `sign-up` |
| `POST /register/email/password` | `sign-up` |
| `POST /register/email/start` | `sign-up` |
| `POST /register/email/verify` | `sign-up` |
| `POST /reset-password/complete` | `recovery` |
| `POST /reset-password/initiate` | `recovery` |
| `POST /setup/complete` | `org-setup` |
| `POST /setup/domains` | `org-setup` |
| `POST /setup/domains/:id/verify` | `org-setup` |
| `POST /setup/fresh-code` | `org-setup` |
| `POST /setup/fresh-code/verify` | `org-setup` |
| `POST /setup/open` | `org-setup` |
| `POST /setup/scim/directory` | `org-setup` |
| `POST /setup/scim/tokens` | `org-setup` |
| `POST /setup/sso/draft/submit` | `org-setup` |
| `POST /setup/sso/oidc` | `org-setup` |
| `POST /setup/sso/saml` | `org-setup` |
| `POST /setup/sso/saml/prepare` | `org-setup` |
| `POST /setup/sso/tests` | `org-setup` |
| `POST /setup/verify` | `org-setup` |
| `POST /sso/:org_slug/start` | `identify`, `sign-in`, `mfa` |
| `POST /sso/handoff` | `sso-return` |
| `POST /switch-org` | `invitation` |
| `POST /web/session` | `magic-link`, `finish` |
| `PUT /profile` | `sign-up` |
