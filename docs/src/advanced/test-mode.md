# Test mode

Automated tests, app-store review accounts and QA need to sign in by email code or SMS code without reading a mailbox
or a phone. Test mode gives the addresses and numbers you choose one fixed code, on a deployment that is **not**
production.

```toml
[test_mode]
identifiers = ["*+test@example.com", "review@example.com", "+9100000000*"]   # TEST_MODE_IDENTIFIERS (comma-separated)
code = "424242"                                              # TEST_MODE_CODE, six digits
allow_loopback_http_issuer = false                           # TEST_MODE_ALLOW_LOOPBACK_HTTP_ISSUER
```

- An address matching one of `identifiers` (`*` matches any run of characters; case does not matter) gets `code` as
  its sign-in and sign-up email code (`/email/otp/send` and `/email/otp/verify`, `/register/email/*`). No email is
  sent, and no email provider is needed for those addresses. Every other address is untouched and gets a real code.
- A phone number matching a phone pattern (`+`, six to fifteen digits, and an optional `*` at the end, such as
  `+9100000000*`) gets `code` as its sign-in and sign-up SMS code (`/otp/send` and `/otp/verify`, and the older
  `/phone/otp/request` and `/phone/otp/verify`). The number is matched as the sign-in stores it, `+` and digits, so
  `+91 00000 00001` and `+910000000001` are the same number. No SMS is sent and no provider is asked to send or check
  the code: not Message Central (whose VerifyNow normally makes and checks codes itself), not the webhook, none. It
  works with SMS off. Every other number goes to the provider as usual.
- Re-authentication codes get `code` too, so an app's sensitive flows can be tested without a mailbox or a phone, but
  only where the code alone would sign the account in:
  - a step-up or re-auth code (`/account/step-up/otp`, `/account/reauth/otp`) and the account-deletion SMS code, when
    the account has no authenticator app or passkey, owes no second factor under the MFA policy, belongs to no
    organization that requires another sign-in, holds no console role and, for a number, isn't stale. Step-up proves
    that the person holding a session is its owner; for any other account the fixed code would get round that, so
    its code stays real;
  - the code to a phone being attached (`/phone/attach/*`), whenever the new number matches: it proves the number,
    and the account has proved itself with a re-auth code first.

  An account merge's donor code, recovery, password reset, SSO linking, setup links and the account-deletion email
  code are always real. A fixed code issued while test mode covered an address or number stops working once it no
  longer does (test mode turned off over the same store).
- Each use is audited: `TestMode.CodeUsed` with `step` (`send` or `verify`), `purpose` and the address's or number's
  SHA-256 (`identifier_sha256`; for a number, of its stored form), never the value itself; an SMS use also carries
  `channel: "sms"`. An SMS use's `purpose` is `sign_in`, `reauth`, `phone_attach`, `account_deletion` or `merge`; an
  email use's is the code's purpose (`sign_in`, `sign_up`, `reauth`). A re-authentication use may have no IP or user
  agent: some of those codes are sent deep in a flow, with no request at hand. The log warns at boot that test mode is on.
- `allow_loopback_http_issuer` (default `false`, env `TEST_MODE_ALLOW_LOOPBACK_HTTP_ISSUER`) lets an organization's
  OpenID Connect provider be an `http://` issuer, such as a second Lullaby on `http://127.0.0.1`. It exists for the
  browser test suite's stub identity provider, needs no identifiers or code, and with it off the organization SSO
  route accepts `https` issuers only.
- **The server refuses to start** with test mode set (`allow_loopback_http_issuer` included) when
  `DEPLOYMENT_NAME=production`, and when the code is not six
  digits or an identifier is neither an email pattern nor a phone pattern. A phone pattern needs at least six digits
  so that one pattern can't catch a whole country's real numbers.

Everything else about those sign-ins is real: rate limits, the second factor if the account has one, passwordless
sign-up if the client allows it.
