<p align="center">
  <img src=".github/assets/lullaby-icon.svg" width="96" height="96" alt="">
</p>

<h1 align="center">Lullaby</h1>

<p align="center">
  <strong>Self-hostable sign-in for your apps.</strong><br>
  An OAuth 2.0 and OpenID Connect provider with hosted sign-in pages, passkeys, single sign-on, SCIM and an admin
  console. One Rust binary on PostgreSQL and Redis.
</p>

<p align="center">
  <a href="https://github.com/VanitasCaesar1/lullaby/actions/workflows/ci.yml"><img src="https://github.com/VanitasCaesar1/lullaby/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="Apache 2.0 license"></a>
  <img src="https://img.shields.io/badge/rust-1.95%2B-orange" alt="Rust 1.95 or later">
  <a href="ROADMAP.md"><img src="https://img.shields.io/badge/status-pre--1.0-lightgrey" alt="Status: pre-1.0"></a>
</p>

<p align="center">
  <a href="https://vanitascaesar1.github.io/lullaby/"><b>Website</b></a> ·
  <a href="https://vanitascaesar1.github.io/lullaby/docs/">Docs</a> ·
  <a href="https://vanitascaesar1.github.io/lullaby/docs/getting-started/quick-start/">Quick start</a> ·
  <a href="ROADMAP.md">Roadmap</a> ·
  <a href="https://vanitascaesar1.github.io/lullaby/docs/changelog/">Changelog</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

<p align="center">
  <img src="site/public/press/lullaby-bento.png" width="100%" alt="Lullaby's sign-in page under a night sky, a code sent by SMS on a phone, the same card in English and Hindi, the admin console's users list, three brands on one sign-in card, and the Docker Compose commands that start it.">
</p>

---

Your apps send people to Lullaby to sign in and get standard tokens back. Lullaby keeps the accounts, credentials,
sessions, organizations and audit trail, and shows the sign-in pages under your name and colours. It is in the same
class as Keycloak, Zitadel and Logto, and nothing in it is tied to one company, country or provider.

```sh
cp .env.example .env              # set POSTGRES_PASSWORD
docker compose -f deploy/docker-compose.yml --env-file .env up --build
# sign up at http://localhost:3005 (codes appear in the server log), then make yourself the owner:
docker compose -f deploy/docker-compose.yml exec lullaby /app/lullaby grant-owner you@example.com
```

## Why Lullaby

|                          |                                                                                              |
| ------------------------ | -------------------------------------------------------------------------------------------- |
| **Standards, not SDKs**  | Any OAuth 2.0 or OpenID Connect library works: PKCE, refresh rotation, discovery and JWKS.   |
| **Hosted pages**         | Sign-in, sign-up, recovery and second factors are built, translated and accessible. You brand them; you don't build them. |
| **Your brand, safely**   | Colours, logos, fonts, corners and custom CSS for the deployment; apps and organizations override parts of it. A brand that breaks contrast isn't saved. |
| **For B2B too**          | Organizations with roles, invitations and verified domains, per-organization SAML and OIDC single sign-on, and SCIM. |
| **Careful by default**   | Step-up proofs before sensitive actions, a hash-chained audit log, rate limits, breached-password checks, and a server that refuses an unsafe configuration on a public interface. |
| **Stable contracts**     | Error codes, claims, scopes, webhooks and CSS part names are listed in [`contracts/`](contracts/README.md) and checked in CI. |
| **One binary**           | Rust and Axum on PostgreSQL and Redis (or Dragonfly). Migrations are embedded and run at start-up. |

## What's in it

- **Sign-in:** email and password, email codes, magic links, SMS codes, passkeys (WebAuthn), Google and Apple ID
  tokens, upstream OpenID Connect providers, LDAP and Active Directory, account recovery, trusted devices.
- **Second factors:** authenticator apps (TOTP), passkeys and backup codes; MFA policies, adaptive MFA and step-up.
- **OAuth 2.0 and OpenID Connect:** authorization code with PKCE, refresh token rotation, client credentials, device
  authorization (RFC 8628), pushed authorization requests (RFC 9126), dynamic client registration (RFC 7591),
  introspection (RFC 7662), revocation (RFC 7009), discovery and JWKS with key rotation.
- **Organizations:** teams, invitations, custom roles and scopes, verified domains, SAML 2.0 and OIDC single sign-on,
  SCIM 2.0 directory sync, and setup links for an organization's IT contact.
- **For your services:** machine clients, API keys, JWT templates, user metadata, webhooks with Standard Webhooks
  signatures, an events API, log streams, an optional OpenFGA mirror, and the `@lullaby/auth-client` TypeScript client.
- **Operations:** an admin console with team roles, a hash-chained audit log, captcha, credential-stuffing detection
  and security alerts.
- **Privacy:** consent records, data export, account deletion with an erasure proof, data-subject requests and
  retention schedules.
- **Messages:** SMS through Twilio, Message Central or your own signed webhook; email through SMTP, Resend or your own
  signed webhook.

## How it works

```mermaid
flowchart LR
  app["Your app"] -- "1. authorize (PKCE)" --> pages["Lullaby hosted pages"]
  pages -- "2. code" --> app
  app -- "3. token" --> api["Lullaby API"]
  api -- "ID, access and refresh tokens" --> app
  api --- pg[("PostgreSQL")]
  api --- redis[("Redis or Dragonfly")]
  api -- "webhooks, log streams" --> yours["Your services"]
```

Native apps hold their tokens and use PKCE. Web apps keep them on a backend and give the browser an httpOnly cookie.
Your services check access tokens against the JWKS, or call the management API with a machine client.

## Run it

With Docker Compose, use the commands at the top. With Cargo, given PostgreSQL and Redis:

```sh
(cd web && npm ci && npm run build)
createdb lullaby
DATABASE_URL=postgres://localhost/lullaby REDIS_URL=redis://127.0.0.1:6379 \
EMAIL_PROVIDER=log EMAIL_FROM=no-reply@example.com \
  cargo run --release --bin lullaby
```

Then open `http://localhost:3005`. `config.toml` is a commented example of every setting. Environment variables
override it, and secrets are only read from the environment (`.env.example` lists them). The
[quick start](https://vanitascaesar1.github.io/lullaby/docs/getting-started/quick-start/) goes on to connect an app.

## Status

Lullaby is **pre-1.0**. The features above are built and tested: a large in-process suite, database-backed tests, a
browser suite for the hosted flows and an end-to-end smoke test of the real server. But:

- there are no published releases, images or npm packages yet;
- wire formats may change before 1.0, and the [changelog](CHANGELOG.md) says when they do;
- it has not yet run in production under this name.

What is planned is in the [roadmap](ROADMAP.md).

## What Lullaby does not do

- It isn't a hosted service. You run it, and you own the database and its backups.
- It isn't a policy engine. It issues roles and scopes; for fine-grained permissions it can mirror relationships into
  OpenFGA.
- It doesn't send messages itself. Email and SMS go through the provider you configure.

## Documentation

The docs are on the [website](https://vanitascaesar1.github.io/lullaby/docs/): getting started, concepts, client
guides, single sign-on and SCIM, operations, the API and the design system. The OpenAPI 3.1 document is served at
`/openapi.json`, and the website publishes an [`llms.txt`](https://vanitascaesar1.github.io/lullaby/llms.txt) for
coding agents. The pages are the MDX files in [`site/content/docs`](site/content/docs), so a change in behaviour and its
docs land in the same pull request.

## Project layout

```text
crates/
  api/        lullaby-api: the `lullaby` binary (Axum handlers, routes, middleware, workers)
  auth/       lullaby-core: JWT, passwords, TOTP, WebAuthn, SAML, codes, SMS and email providers
  common/     lullaby-common: configuration, shared types, errors
  storage/    lullaby-storage: PostgreSQL (sqlx) repositories and the cache
migrations/   001_baseline.sql and later numbered changes, embedded and applied at start-up
web/          the React app: hosted sign-in, account pages and the admin console
packages/
  auth-client/  @lullaby/auth-client, generated from the OpenAPI document
contracts/    the public names integrators can depend on
site/         the website: the landing page and the docs (Next.js and Fumadocs)
docs/designs/ design docs for larger changes
deploy/       the example Docker Compose stack
scripts/      smoke.sh (end-to-end smoke test) and e2e.sh (the TypeScript client against a server)
```

## Contributing

```sh
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings
LULLABY_TEST_DATABASE_URL=postgres://localhost/lullaby_test_lullaby cargo test --workspace
cd web && npm ci && npm run typecheck && npm test
```

Building needs Rust 1.95 or later, Node 22 and the SAML libraries (pkg-config, OpenSSL, libxml2, libxmlsec1 and
libclang). Tests only accept databases whose name starts with `lullaby_test_`. Read [CONTRIBUTING.md](CONTRIBUTING.md)
before you open a pull request. [AGENTS.md](AGENTS.md) holds the same rules for coding agents. Report security
problems privately, as [SECURITY.md](SECURITY.md) describes.

## Licence

Lullaby is licensed under the [Apache License 2.0](LICENSE) (see also [NOTICE](NOTICE)). Third-party code vendored into
the repository keeps its own licence: see [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md). Unless you say otherwise,
any contribution you submit is licensed under the same terms, as section 5 of the Apache License provides.
