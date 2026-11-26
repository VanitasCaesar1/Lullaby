# Step-up

A bearer token proves a session, not that its person is present. Before a sensitive action (deleting the account,
changing a factor, a destructive console action, an action your own app guards) Lullaby asks for a **step-up proof**:
the person proves presence again and gets a short-lived proof bound to the user, the session and one purpose. The
proof is spent once.

## Minting a proof

Signed-in routes (bearer token or the console's cookie session):

| Route | Body | Answer |
|---|---|---|
| `POST /account/step-up/otp` | `{}` | sends a code to the verified phone or email: `{request_id, channel, destination_hint}` |
| `POST /account/step-up/passkey/start` | `{}` | `{challenge_id, challenge}` for `navigator.credentials.get` |
| `POST /account/step-up` | `{purpose, method: "otp", request_id, otp}`, `{purpose, method: "totp", code}` or `{purpose, method: "passkey", challenge_id, credential}` | `{proof_token, purpose, expires_in}` |

A proof (`spt_` and 43 characters) lives five minutes. A password is never accepted: a step-up guards against a stolen
session, and the password is what is most often stolen with it.

Three strengths:

- **Any factor** (a code to the verified phone or inbox, the authenticator app, a passkey): `account_delete`,
  `password_change`, `email_change`, `phone_change`, `revoke_other_sessions`, `org_credential_create`, `account_merge`,
  and the relying-party purposes below.
- **Factor only** (the authenticator app or a passkey, never a code, as GitHub's "sudo mode"): `factor_enrol`,
  `mfa_change`, `passkey_change`, `session_revoke_held`. Whoever holds the phone or inbox (a SIM swap, a mailbox
  takeover) cannot replace the factors that protect the account.
- **Anchored for an organization** (the app or a passkey that is anchored for the organization the request names):
  the enterprise SSO, directory and organization-webhook purposes (`sso_*`, `setup_link_manage`, `scim_*`,
  `org_webhook_change`). Send `organization_id` with `POST /account/step-up`.

Console actions use `console_*` purposes; an administrator always has a second factor, so the console asks for one.

## Spending a proof

Lullaby spends the proofs for its own routes: send the proof in the `X-Lullaby-Step-Up` header. A missing, wrong,
spent, expired or foreign proof is one answer, `403 {"error": "step_up_required"}`; ask again.

Your own services spend proofs for actions they guard, through a [machine client](../advanced/machine-clients.md) with
the scope `internal:step_up`:

```http
POST /internal/step-up/consume
Authorization: Bearer <machine client token>
Content-Type: application/json

{"proof_token": "spt_...", "subject": "<user id>", "session_id": "<session id>", "purpose": "payout_approve"}
```

`204` means the proof was valid for that person, session and purpose and is now spent; `403` otherwise. A proof made by
a session signed in through an organization's identity provider answers `200 {"sso_org_id": "<uuid>"}` instead: check
that the action belongs to that organization.

## Purposes for your apps

Built in for relying parties: `emergency_access` (break-the-glass access to records your app guards),
`billing_cancel` and `billing_refund`. An organization's identity provider may re-authenticate the person for these.
Declare any others in `config.toml`:

```toml
[step_up]
app_purposes = ["payout_approve", "api_key_reveal"]
```

Each is 3 to 64 lowercase letters, digits or `_`, at most 32 of them, and cannot reuse a built-in or `console_*` name;
a bad list refuses boot.
