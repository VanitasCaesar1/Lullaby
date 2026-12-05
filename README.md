# Lullaby

Lullaby is a self-hostable identity and sign-in service: an OAuth 2.0 authorization server and OpenID Connect provider
with hosted sign-in pages, account pages and an admin console. Your apps send people to Lullaby to sign in and get
standard tokens back; Lullaby keeps the accounts, credentials, sessions, organizations and the audit trail. It is in
the same class as Keycloak, Zitadel and Logto: one Rust binary backed by PostgreSQL and Redis.

Nothing in it is tied to one product, country or provider: the product name, sign-in methods, message providers, OAuth
clients, retention periods and compliance clocks are configuration.

**Status: pre-1.0.** The features below are built and tested (a large in-process suite plus an end-to-end smoke test
of the real server), but Lullaby has not run in production under this name, wire formats may change before 1.0, and
there are no published releases or images yet. See [ROADMAP.md](ROADMAP.md).

## Features

- **Sign-in:** email and password, email codes, magic links, SMS codes, phone and password, passkeys (WebAuthn),
  Google and Apple ID tokens, upstream OpenID Connect providers (e.g. Microsoft Entra ID), LDAP / Active Directory,
  account recovery, trusted devices
- **Second factors:** authenticator apps (TOTP), passkeys, backup codes; MFA policies, adaptive MFA (new country,
  new device, inactivity, impossible travel), step-up proofs for sensitive actions
- **OAuth 2.0 / OIDC:** authorization code with PKCE, refresh token rotation, client credentials, device authorization
  (RFC 8628), pushed authorization requests (RFC 9126), dynamic client registration (RFC 7591), introspection
  (RFC 7662), revocation (RFC 7009), discovery, JWKS, RS256 key rotation from the console
- **Organizations:** departments and teams, invitations, roles and scopes, custom roles, verified domains, per-organization
  SAML 2.0 and OIDC single sign-on, SCIM 2.0 directory sync, self-serve setup links for an organization's IT contact
- **For your services:** machine clients (client credentials) with scoped `/internal/*` APIs, organization API keys
  and machine apps, JWT templates (custom claims), user metadata, webhooks (Standard Webhooks signatures), an events
  API, log streams to Datadog, Splunk or HTTPS, an optional OpenFGA mirror, the `@lullaby/auth-client` TypeScript client
- **Operations:** an admin console with team roles (owner, admin, support, read-only), MFA for administrators and
  step-up before destructive actions, a hash-chained audit log, rate limits, captcha (Cloudflare Turnstile),
  credential-stuffing detection, breached-password checks, security alerts
- **Privacy:** consent notices and records, data export, account deletion with an erasure proof, data-subject rights
  requests, retention schedules, inactive-account erasure (off by default), an incident register with configurable
  reporting clocks
- **Messages:** SMS through Twilio, your own signed webhook or Message Central; email through SMTP, Resend or your own
  signed webhook; a `log` provider for development

## Quick start

With Docker Compose (PostgreSQL, Redis and Lullaby):

```bash
cp .env.example .env            # set POSTGRES_PASSWORD
docker compose -f deploy/docker-compose.yml --env-file .env up --build
# sign up at http://localhost:3005 (codes appear in the server log), then:
docker compose -f deploy/docker-compose.yml exec lullaby /app/lullaby grant-owner you@example.com
```

With Cargo, given PostgreSQL and Redis:

```bash
(cd web && npm ci && npm run build)
createdb lullaby
DATABASE_URL=postgres://localhost/lullaby REDIS_URL=redis://127.0.0.1:6379 \
EMAIL_PROVIDER=log EMAIL_FROM=no-reply@example.com \
  cargo run --release --bin lullaby
```

Then open `http://localhost:3005`. The full walk-through, including connecting an app, is in
[site/content/docs/getting-started/quick-start.mdx](site/content/docs/getting-started/quick-start.mdx).

## Configuration

`config.toml` is a commented example of every section; environment variables override it, and secrets are only ever
read from the environment (`.env.example` lists them). On a public interface the server refuses to start with an
unsafe configuration (open CORS, a localhost issuer, no master key, a development message provider, ...). Reference:
[site/content/docs/getting-started/configuration.mdx](site/content/docs/getting-started/configuration.mdx).

## Documentation

The docs are the website's pages in `site/content/docs` (`cd site && npm ci && npm run dev`): quick start, configuration, clients, sign-in methods,
organizations, single sign-on and SCIM, machine clients, messaging, OpenFGA, the admin console, abuse protection,
privacy, and the API reference. The OpenAPI 3.1 document is served at `/openapi.json` and committed at
`packages/auth-client/openapi.json`.

## Project layout

```text
crates/
  api/        lullaby-api: the `lullaby` binary (Axum handlers, routes, middleware, workers)
  auth/       lullaby-core: JWT, passwords, TOTP, WebAuthn, SAML, OTP, SMS and email providers
  common/     lullaby-common: configuration, shared types, errors
  storage/    lullaby-storage: PostgreSQL (sqlx) repositories and the cache
migrations/   001_baseline.sql and later numbered changes (embedded, applied at start-up)
web/          React app: hosted sign-in, account pages, admin console (built into static/)
packages/
  auth-client/  @lullaby/auth-client, generated from the OpenAPI document
site/         the website: landing page and docs (Next.js, Fumadocs), published to GitHub Pages
docs/designs/ the design docs
deploy/       example Docker Compose stack
scripts/      smoke.sh (end-to-end smoke test), e2e.sh (TypeScript client against a server)
```

## Development

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
createdb lullaby_test_lullaby
LULLABY_TEST_DATABASE_URL=postgres://localhost/lullaby_test_lullaby LULLABY_REQUIRE_DB=1 \
  cargo test --workspace -- --test-threads=4
LULLABY_SMOKE_DATABASE_URL=postgres://localhost/lullaby_test_smoke scripts/smoke.sh
cd web && npm ci && npm run typecheck && npm test && npm run build
cd packages/auth-client && npm ci && npm run build && npm test
```

Building needs Rust 1.95+, Node 22, and the SAML dependencies (pkg-config, OpenSSL, libxml2, libxmlsec1, libclang).
Tests only accept databases whose name starts with `lullaby_test_`. Details:
[site/content/docs/contributing/development.mdx](site/content/docs/contributing/development.mdx). Contributor and agent rules:
[AGENTS.md](AGENTS.md).

## Licence

Lullaby is licensed under the Apache License, Version 2.0 ([LICENSE](LICENSE), [NOTICE](NOTICE)). Third-party code
vendored into the repository keeps its own licence: see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
Unless you say otherwise, any contribution you submit for inclusion in Lullaby is licensed under the same terms, as
section 5 of the Apache License provides, without any additional terms or conditions.
