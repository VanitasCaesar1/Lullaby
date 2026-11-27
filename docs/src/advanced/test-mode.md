# Test mode

Automated tests, app-store review accounts and QA need to sign in by email code without reading a mailbox. Test mode
gives addresses you choose one fixed code, on a deployment that is **not** production.

```toml
[test_mode]
identifiers = ["*+test@example.com", "review@example.com"]   # TEST_MODE_IDENTIFIERS (comma-separated)
code = "424242"                                              # TEST_MODE_CODE, six digits
```

- An address matching one of `identifiers` (`*` matches any run of characters; case does not matter) gets `code` as
  its sign-in and sign-up email code (`/email/otp/send` and `/email/otp/verify`, `/register/email/*`). No email is
  sent, and no email provider is needed for those addresses. Every other address is untouched and gets a real code.
- Only sign-in and sign-up codes: re-authentication, recovery, account merge, SSO linking and setup-link codes are
  always real.
- Each use is audited: `TestMode.CodeUsed` with `step` (`send` or `verify`), `purpose` and the address's SHA-256
  (`identifier_sha256`), never the address itself. The log warns at boot that test mode is on.
- **The server refuses to start** with test mode set when `DEPLOYMENT_NAME=production`, and when the code is not six
  digits or an identifier is not an email pattern.

Everything else about those sign-ins is real: rate limits, the second factor if the account has one, passwordless
sign-up if the client allows it.
