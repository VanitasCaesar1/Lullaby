# Sign-in methods

Which ways in the hosted sign-in offers is the **sign-in experience**, one row in the database edited in the console
(**Settings**) or with `PUT /admin/sign-in-experience`. Apps read the public part at `GET /sign-in-experience`. A
method that is off is refused by its routes too (`403 method_disabled`), not only hidden.

| Method | Setting | Needs | Routes |
|---|---|---|---|
| Email + password | `sign_in[identifier=email].password` | an email provider for sign-up and resets | `/login`, `/register/email/*` |
| Email code | `sign_in[identifier=email].verification_code` | an email provider | `/email/otp/*` |
| Magic link | `sign_in[identifier=email].magic_link` | an email provider | `/magic-link/*` |
| SMS code | `sign_in[identifier=phone].verification_code` | an SMS provider | `/phone/otp/*`, `/otp/*` |
| Phone + password | `sign_in[identifier=phone].password` | an SMS provider for verification | `/login/phone` |
| Passkey | `passkey_sign_in` | `[webauthn]` set for your domain | `/login/passkey/*` |
| Google, Apple | `social` | `[social.*]` client ids | `/social/token` (native ID token), `/social/*/authorize` |
| Upstream OIDC (e.g. Microsoft Entra ID) | `social` (`microsoft`) and an upstream provider row | the provider's client secret in `UPSTREAM_SECRET_*` | `/upstream/:provider/*` |
| Organization SSO (SAML, OIDC) | per organization | `ENTERPRISE_SSO_ENABLED=true` | `/sso/*`, see [SSO](../advanced/sso.md) |
| LDAP / Active Directory | `[ldap]` | a directory | `/login/ldap` |

Sign-up has its own settings (`sign_up`): which identifiers may create an account, whether a password is asked for,
whether the identifier must be verified first, and which apps must show the terms before continuing.

## What the identifier step offers

- **"Sign in with SSO"** shows only where it leads somewhere: by default (`show_sso_button` unset, "Automatic" in the
  console) when enterprise SSO is on and at least one active organization has single sign-on configured.
  `show_sso_button: true` always shows it, `false` never. `GET /sign-in-experience` answers the result as
  `sso_button`. An address on an organization's SSO domain is sent to its identity provider either way.
- **"No account yet? Create account"** is hidden for an app whose client has `passwordless_sign_up`: the email-code
  step already creates the account. `GET /sign-in-experience?client_id=` answers `passwordless_sign_up` for it.

## Second factors

`mfa.factors` lists what people may enrol: `totp` (authenticator apps), `webauthn` (passkeys) and `backup_code`.
`mfa.policy` says when the hosted pages ask for one: never prompt, prompt at sign-in, prompt at sign-in and sign-up, or
mandatory (a person without a factor must enrol one before getting tokens). Adaptive rules can force the step on a
risky sign-in ([Abuse protection](../advanced/protection.md#adaptive-mfa)), and an organization can require MFA for
its members. A passkey with user verification counts as two factors on its own.

## A number unused for a long time

Carriers give an inactive number to someone new after a while, and a code to that number then proves who holds it
now, not who put it on the login. `stale_phone_days` (unset by default, otherwise 30 to 730, set in the console under
**Settings → Unused phone numbers** or with `PUT /admin/sign-in-experience`) stops a code alone from reaching a login through a number unused for longer than that:

- `/otp/verify` and `/phone/otp/verify` answer `403` with `{"error": "phone_sign_in_stale", "message": "...",
  "email_hint": "a***@example.com"}`. The hint is the login's verified email, masked, and is left out when it has none.
  An app offers email sign-in with it, or points to support without it. Nothing changes on the login.
- The SMS password reset refuses to set a password (`403 phone_sign_in_stale`, without a hint), and the recovery
  ladder doesn't count the phone.

A number's last use is the newest of its verification and the last activity of the sessions it signed in, so a login
kept signed in by phone never goes stale. A login with an authenticator app keeps its authenticator step instead. An
administrator frees a number for its new holder by changing the old login's phone. Design:
`docs/designs/dormant-phone-sign-in.md`.

## Messages

Codes and links go out through the providers in `[sms]` and `[email]`: Twilio, a signed webhook to your own gateway,
Message Central, SMTP, Resend, or the development-only `log` provider. See
[SMS and email delivery](../advanced/messaging.md). With no provider, the methods that need one cannot work; the
server refuses a provider that is enabled without its credentials.
