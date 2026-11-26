# Lullaby

Lullaby is a self-hostable identity and sign-in service: an OAuth 2.0 authorization server and OpenID Connect
provider with its own hosted sign-in pages, account pages and admin console. Your apps send people to Lullaby to sign
in and get standard tokens back; Lullaby keeps the accounts, credentials, sessions, organizations and audit trail.

It is one Rust binary (`lullaby`) backed by PostgreSQL and Redis (or Dragonfly). Nothing in it is tied to one product,
country or provider: names, sign-in methods, message providers, clients and retention periods are configuration.

> **Status: pre-1.0.** The features below are built and covered by tests, and a scripted end-to-end run
> ([Smoke test](contributing/development.md#smoke-test)) exercises the main paths against a real server. It has not run
> in production under its current name, wire formats may still change before 1.0, and the licence is still to be
> decided. See `ROADMAP.md` in the repository for what is missing.

## What it does

**Sign-in methods**
- Email and password, email one-time codes, magic links, SMS one-time codes and phone + password
- Passkeys (WebAuthn) for sign-in and as a second factor; authenticator apps (TOTP); backup codes
- Social sign-in with Google and Apple ID tokens; upstream OpenID Connect providers (for example Microsoft Entra ID)
- LDAP / Active Directory for staff
- Account recovery, trusted devices, adaptive MFA (new country, new device, inactivity, impossible travel)

**Standards**
- OAuth 2.0 authorization code flow with PKCE, refresh tokens with rotation, client credentials, device authorization
  (RFC 8628), token introspection (RFC 7662) and revocation (RFC 7009), dynamic client registration
- OpenID Connect discovery, JWKS, ID tokens and userinfo; RS256 signing keys with rotation from the console
- SAML 2.0 and OIDC single sign-on per organization, with verified domains; SCIM 2.0 directory sync

**Organizations and access**
- Organizations with departments and teams, invitations, member roles and scopes, custom roles per organization
- Global roles, JWT templates (custom claims per app), user metadata
- Machine clients for your own services, organization API keys and machine apps
- An optional mirror of organizations and roles into OpenFGA

**Operations**
- An admin console with team roles (owner, admin, support, read-only), MFA for administrators and step-up proofs before
  destructive actions
- A tamper-evident audit log, webhooks (platform and per organization), an events API and log streams
- Rate limits, captcha (Cloudflare Turnstile), credential-stuffing detection, lockouts and security alerts
- Retention schedules, erasure with proof, consent records and data-subject rights requests (optional privacy features
  you configure for your jurisdiction)
- SMS through Twilio, your own webhook gateway or Message Central; email through SMTP, Resend or your own webhook

## How it fits together

```text
 your web app ──┐                         ┌── PostgreSQL (accounts, sessions, audit, config)
 your mobile app├─ OAuth 2.0 / OIDC ──► lullaby ──┤
 your services ─┘  (/authorize, /token,   │        └── Redis / Dragonfly (codes, rate limits, caches)
                    /userinfo, /internal) │
                                           └── SMS and email providers, webhooks, log streams
```

The hosted pages (sign-in, consent, account, console) are a React app built into `static/` and served by the same
binary. Apps either redirect to `/authorize` (web and native apps) or call the sign-in APIs directly.

## Where to go next

- [Quick start](getting-started/quick-start.md): run it with Docker Compose or Cargo and sign in.
- [Configuration](getting-started/configuration.md): `config.toml` and the environment.
- [OAuth clients](advanced/custom-clients.md) and the [developer guide](guides/developer-guide.md): connect an app.
- [API reference](api/openapi.md): the OpenAPI document and the endpoint pages.
