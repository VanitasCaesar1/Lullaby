# Roadmap

Where Lullaby stands and what is left before a 1.0 release. A 1.0 means: someone who has never seen the code can deploy
it from a published artifact, connect their apps, rely on the wire formats not changing under them, and upgrade to the
next release without losing data.

## Where it stands

Built and covered by tests: every feature listed in `README.md` (sign-in methods, MFA and step-up, OAuth 2.0 / OIDC,
organizations, SAML and OIDC SSO, SCIM, machine clients and API keys, webhooks, events, log streams, the admin console,
abuse protection, privacy features, the optional OpenFGA mirror). The workspace has a large in-process and
database-backed test suite, and `scripts/smoke.sh` drives a real server end to end (sign-up, sign-in, the first
Owner, the console session, authorization code with PKCE, refresh, introspection, revocation, a machine client).
Nothing in the code or the seeded data is tied to one company, country or provider.

## Before 1.0

### Release and distribution

- **Licence.** Decide it. The crates declare `MIT OR Apache-2.0`, but there is no licence file and the decision is
  open; nothing should be published before it is made.
- **Releases.** Versioned releases with a changelog, a published container image (multi-arch), and a published
  `@lullaby/auth-client`. The `Dockerfile` and `deploy/docker-compose.yml` exist but have not been built and run in a
  release pipeline yet (CI builds the image; nothing publishes it).
- **Upgrades.** Lullaby has one baseline migration and no deployment that applied it. From the first release on,
  migrations are append-only; add an upgrade test that applies release N's schema and data, then N+1's migrations.

### Correctness and hardening

- **Revoked sessions at `/userinfo`.** Revoking a refresh token ends the session, and the account routes refuse its
  access tokens at once, but `/userinfo` checks only the token's signature and lifetime, so it answers until the access
  token expires (15 minutes by default). Check the session there too.
- **Known failing and flaky tests.** Three DB-backed tests fail on the current code
  (`sso_oidc_tests::link_proof::a_passkey_the_idp_could_have_influenced_or_another_persons_does_not_link`,
  `sso_oidc_tests::reauth::a_bound_session_is_offered_only_anchored_passkeys_and_steps_up_with_one`,
  `scim_owner_requeue::the_migration_queues_every_live_person_and_each_deleted_accounts_latest_row_once`), and a few
  are flaky when the whole suite shares one database (`lockout_tests::mfa_attempt_counter_is_atomic` may be a real
  counter race). Fix or explain each.
- **Live identity providers.** SAML and SCIM are verified against Keycloak and authentik only. Run Microsoft Entra ID,
  Okta, ADFS and Shibboleth, and Microsoft's and Okta's SCIM validators.
- **SAML gaps.** SP-initiated single logout is not built; AES-256-GCM and SHA-256 OAEP encrypted assertions are refused
  until `samael` supports them.
- **The end-to-end test covers the console without MFA.** `scripts/smoke.sh` signs the Owner in with
  `ADMIN_MFA_REQUIRED=false`; add the TOTP enrolment and MFA sign-in to it, and a passkey path with a soft
  authenticator.
- **Defaults that should be configuration.** Social sign-in providers default to enabled in code (the shipped
  `config.toml` turns them off; the code default should be off). The one-year floor on security-log retention and the
  30-day rights-request deadline are constants. The built-in relying-party step-up purposes (`emergency_access`,
  `billing_cancel`, `billing_refund`) should become ordinary `[step_up] app_purposes` with a per-purpose switch for
  IdP re-authentication.
- **Legacy surfaces.** The `X-Lullaby-Signature`, `X-Lullaby-Event` and `X-Lullaby-Delivery` webhook headers (superseded
  by Standard Webhooks), the HS256 access-token path (RS256 is what production uses), and personal API keys (they answer
  `501`; organization API keys are the real ones) should be removed before the wire format freezes.
- **A security review by someone outside the project**, and `cargo audit` / `npm audit` clean at release time.

### Product

- **Languages.** The hosted pages and the messages are English only; add a translation layer and per-user locale.
- **Phone invitations.** An invitation to a phone-only account sends nothing yet.
- **Operator onboarding.** A first-run page in the console (instead of `lullaby grant-owner`) would make the first Owner
  discoverable; keep the command for recovery.
- **Admin API for automation.** The console API is a cookie-session API for the console. Operators who script their
  deployment need a token-based admin API (scoped machine-client access to user and client management).

### Documentation

- The book's API prose pages (`docs/src/api/*`) and integration guides predate parts of the current code; the OpenAPI
  document (`/openapi.json`) is authoritative. Check each page against it, and generate the endpoint reference from it.
- Many code comments still cite internal design identifiers (sections, decision numbers) whose design documents were
  removed; replace them with plain reasons or links to the book.
- A deployment guide for Kubernetes and a backup and restore runbook.

## After 1.0

- Organization-level audit-log streams.
- More SMS and email providers (each is a small adapter behind the existing traits).
- WebAuthn attestation policies and enterprise passkey controls.
- A hosted demo.
