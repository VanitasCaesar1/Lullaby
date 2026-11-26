# Treato ID Developer Guide

How to integrate your application with Treato ID as an OAuth 2.0 / OpenID Connect identity provider.

## What Treato ID Is

Treato ID is a self-hosted identity provider (IdP) — like Google Accounts, but yours. It handles:

- User registration, login, password management
- Multi-factor authentication (TOTP, passkeys, backup codes)
- OAuth 2.0 Authorization Code flow with PKCE
- OpenID Connect (OIDC) for identity tokens
- Token introspection and revocation (RFC 7662, RFC 7009)
- Session management, login history, audit logs
- Phone-based OTP login (bring your own SMS provider)
- Enterprise SSO (SAML, OIDC federation)
- Organization and member management

## Quick Start: "Sign in with Treato ID"

### 1. Register Your App

```bash
curl -X POST https://your-treato-id-instance/clients \
  -H "Content-Type: application/json" \
  -d '{
    "client_id": "my-app",
    "name": "My Application",
    "redirect_uris": ["https://myapp.com/callback", "http://localhost:3000/callback"],
    "scopes": ["openid", "profile", "email"],
    "client_type": "public"
  }'
```

For server-side apps that can keep a secret:

```bash
curl -X POST https://your-treato-id-instance/clients \
  -H "Content-Type: application/json" \
  -d '{
    "client_id": "my-backend",
    "name": "My Backend Service",
    "redirect_uris": ["https://myapp.com/api/auth/callback"],
    "scopes": ["openid", "profile", "email", "offline_access"],
    "client_type": "confidential"
  }'
```

The response for confidential clients includes a `client_secret` — save it, it's only shown once.

### 2. Redirect User to Treato ID

```
https://your-treato-id-instance/authorize?
  response_type=code&
  client_id=my-app&
  redirect_uri=https://myapp.com/callback&
  scope=openid profile email&
  state=random-csrf-token&
  code_challenge=BASE64URL(SHA256(code_verifier))&
  code_challenge_method=S256&
  nonce=random-nonce
```

Treato ID shows a login form. After the user authenticates (including MFA if enabled), Treato ID redirects back:

```
https://myapp.com/callback?code=abc123&state=random-csrf-token
```

### 3. Exchange Code for Tokens

```bash
curl -X POST https://your-treato-id-instance/token \
  -d "grant_type=authorization_code" \
  -d "code=abc123" \
  -d "redirect_uri=https://myapp.com/callback" \
  -d "client_id=my-app" \
  -d "code_verifier=your-original-code-verifier"
```

Response:

```json
{
  "access_token": "eyJ...",
  "token_type": "Bearer",
  "expires_in": 900,
  "id_token": "eyJ...",
  "refresh_token": "abc...",
  "scope": "openid profile email"
}
```

### 4. Get User Info

```bash
curl https://your-treato-id-instance/userinfo \
  -H "Authorization: Bearer eyJ..."
```

```json
{
  "sub": "550e8400-e29b-41d4-a716-446655440000",
  "name": "John Doe",
  "email": "john@example.com",
  "email_verified": true
}
```

## Endpoints Reference

### OIDC Discovery

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/.well-known/openid-configuration` | GET | OIDC discovery document |
| `/.well-known/jwks.json` | GET | Public keys for ID token verification |

### OAuth 2.0 Core

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/authorize` | GET | Authorization endpoint (shows login if needed) |
| `/authorize` | POST | Login form submission during OAuth flow |
| `/token` | POST | Token endpoint (code exchange, refresh) |
| `/token/introspect` | POST | Token introspection (RFC 7662) |
| `/token/revoke` | POST | Token revocation (RFC 7009) |
| `/userinfo` | GET | OIDC UserInfo endpoint |

### Client Management

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/clients` | POST | Register a new OAuth client |
| `/clients` | GET | List all registered clients |
| `/clients/:client_id` | GET | Get client details |
| `/clients/:client_id` | DELETE | Delete a client |

### Direct Auth (for first-party apps)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/register` | POST | Create a new user account |
| `/login` | POST | Email + password login |
| `/login/mfa` | POST | MFA verification (TOTP or backup code) |
| `/login/mfa/passkey/start` | POST | Start passkey MFA challenge |
| `/login/mfa/passkey/finish` | POST | Complete passkey MFA challenge |
| `/logout` | POST | End session |
| `/refresh` | POST | Refresh access token |

### Phone Auth (OTP)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/phone/otp/request` | POST | Request OTP via SMS |
| `/phone/otp/verify` | POST | Verify OTP and get tokens |
| `/login/phone` | POST | Phone + password login |

### Password Reset

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/password/reset/request` | POST | Request password reset email |
| `/password/reset/:token` | POST | Complete password reset |
| `/password/reset/:token/validate` | GET | Check if reset token is valid |

### Email Verification

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/email/verify/send` | POST | Send verification email (auth required) |
| `/email/resend` | POST | Resend verification email (auth required) |
| `/email/verify/:token` | POST | Verify email with token |

### Account Management (auth required)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/profile` | GET | Get user profile |
| `/profile` | PUT | Update profile (name, avatar) |
| `/password` | PUT | Change password |
| `/sessions` | GET | List active sessions |
| `/sessions/:id` | DELETE | Revoke a session |
| `/sessions/revoke-all` | POST | Revoke all other sessions |
| `/security/login-history` | GET | Login history |
| `/apps` | GET | Connected OAuth apps |
| `/apps/:client_id` | DELETE | Revoke app access |
| `/account/export` | GET | Export all user data (GDPR) |
| `/account` | DELETE | Delete account permanently |

### 2FA Management (auth required)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/2fa/totp/setup` | POST | Start TOTP setup (returns QR secret) |
| `/2fa/totp/enable` | POST | Enable TOTP with verification code |
| `/2fa/totp/status` | GET | Check TOTP status |
| `/2fa/totp` | DELETE | Disable TOTP |
| `/2fa/passkey/register/start` | POST | Start passkey registration |
| `/2fa/passkey/register/finish` | POST | Complete passkey registration |
| `/2fa/passkeys` | GET | List registered passkeys |
| `/2fa/passkeys/:id` | DELETE | Delete a passkey |
| `/2fa/backup/regenerate` | POST | Generate new backup codes |
| `/2fa/backup/count` | GET | Get remaining backup code count |

### Organizations & SSO (auth required)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/organizations` | POST | Create organization |
| `/organizations` | GET | List user's organizations |
| `/organizations/:org_id` | GET/PUT/DELETE | Manage organization |
| `/organizations/:org_id/sso` | GET/DELETE | SSO configuration |
| `/organizations/:org_id/sso/saml` | POST | Configure SAML SSO |
| `/organizations/:org_id/sso/oidc` | POST | Configure OIDC SSO |
| `/organizations/:org_id/domains` | GET/POST | Domain management |
| `/organizations/:org_id/domains/:id/verify` | POST | Verify domain ownership |
| `/organizations/:org_id/members` | GET/POST | Member management |
| `/organizations/:org_id/members/:user_id` | PUT/DELETE | Update/remove member |

### SSO Login (public)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/sso/:org_slug/login` | GET | Initiate SSO login |
| `/sso/:org_slug/start` | POST | Initiate SSO login from the hosted page |
| `/sso/handoff` | POST | Spend a finished SSO sign-in's one-time handoff |
| `/sso/saml/:org_slug/acs` | POST | SAML assertion consumer |
| `/sso/oidc/:org_slug/callback` | GET | OIDC SSO callback |

### Admin (admin role required)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/admin/users` | GET | List all users |
| `/admin/users/:id` | GET/DELETE | Get/delete user |
| `/admin/users/:id/status` | PUT | Suspend/activate user |
| `/admin/users/:id/role` | PUT | Change user role |
| `/admin/users/:id/unlock` | POST | Unlock locked account |
| `/admin/audit` | GET | Audit logs |
| `/admin/stats` | GET | System statistics |
| `/admin/environment` | GET | Which deployment this is: `{name, issuer, version, peer: {name, url}}` (`peer` is `null` when `PEER_CONSOLE_URL` is unset) |
| `/admin/signing-keys` | GET | The signing keys, their state and age in days (never key material). Console Admin role |
| `/admin/signing-keys/rotate` | POST | Publish a new key as `pending`; it signs 30 minutes later. Console Owner role and a step-up proof (`console_signing_key_rotate`). `409 rotation_in_progress`, `409 secrets_master_key_required` |
| `/admin/signing-keys/:kid/revoke` | POST | `{reason, replace}`: wipe a key. The active key needs `replace` (the pending key, else a newly generated one, becomes active), else `409 no_signing_key_left`. Owner and a step-up proof (`console_signing_key_revoke`). On production `409 revocation_not_enabled` until `SIGNING_KEY_REVOKE_ENABLED=1` |
| `/admin/global-roles` | GET / POST | Global roles with their holder counts; define one `{name, display_name?, description?}`. Writes: console Admin role and a step-up proof (`console_access_catalog_change`) |
| `/admin/global-roles/:name` | PUT / DELETE | `{display_name?, description?}`; delete only a role nobody holds (`409 built_in`, `409 role_in_use`) |
| `/admin/organization-scopes` | GET / POST | Organization scopes with the template roles holding each; define one `{name, description?}` (`org:` names reserved) |
| `/admin/organization-scopes/:name` | PUT / DELETE | `{description}`; delete takes it from template roles, refused while a custom role carries it (`409 scope_in_use`) or for a built-in scope |
| `/admin/organization-roles` | GET / POST | The organization role template; define a role `{name, display_name, description?, scopes}` |
| `/admin/organization-roles/:name` | PUT / DELETE | `{display_name?, description?, scopes?}` (`scopes` replaces the set; `owner` keeps every built-in scope). Delete only an unused, non-built-in role. Rules: `docs/src/concepts/organizations.md` |
| `/admin/clients/:client_id/jwt-template` | GET | The application's JWT template (`{version, template, limits}`; `version` 0 and `template: null` when none). Console Admin role |
| `/admin/clients/:client_id/jwt-template` | PUT | `{claims, expected_version}`: create (`0`) or replace a template. Step-up `console_client_change`. `400 template_invalid` (with `field` and `reason`), `400 template_too_large`, `409 template_version_mismatch` (with `current_version`) |
| `/admin/clients/:client_id/jwt-template` | DELETE | Delete it; `?expected_version=n` optional. Step-up `console_client_change`. `404 template_not_found` |
| `/admin/clients/:client_id/jwt-template/preview` | POST | `{user_id, org_id?, claims?}`: render the draft `claims` (else the saved template) for that person as a token would carry it, saving nothing. Audited (`JwtTemplate.Previewed`) |

**Custom claims (JWT templates).** An application can have a template: up to 16 named claims, each a literal (a string of at most 128 characters, a number or a boolean) or a source, `{"from": "...", "default": ...}`. The sources are closed: `user.public_metadata[.path]`, `org.public_metadata[.path]`, `org.id`, `org.slug`, `org.kind`, `membership.role` and `membership.roles` (`org` and `membership` mean the session's active organization; with none, a claim takes its default or is left out). Private metadata, email, phone and name cannot be named. The rendered claims are in `treato.custom` of that application's access tokens, and only there (not ID tokens, userinfo, impersonation, hosted-page sessions or M2M tokens; a switch-organization token has no client, so it has none either). A claim name cannot shadow a registered or Treato claim, because they are keys of `custom`. `custom` is at most 1,024 bytes and must fit the token's size budget after `public_metadata`; otherwise it is left out and `treato.custom_truncated` is `true`. A change shows in tokens minted after it, refresh included.

**Deployments.** DEV (`devauth.treatoapp.com`) and production (`auth.treatoapp.com`) are separate processes with separate databases. Each sets `DEPLOYMENT_NAME` (`development` or `production`) and `PEER_CONSOLE_URL` (an `https://` URL: the other deployment's console). On a public bind (`HOST=0.0.0.0`) the process refuses to start without both, unless `TREATO_ALLOW_INSECURE=1`. The console shows the name in its header and links to the peer; nothing is copied between deployments.

## API keys and machine apps

Both belong to an organization, never to a person (personal keys still answer `501`). They serve
two needs: a **key** for a service that can call Treato ID to check it (a revoked key stops at
once), and a **machine app** for a service that must verify a token offline (a 15-minute JWT).
Long form: [the Wave 4 design](designs/tokens-developers-wave4.md), Item 3.

Who manages them: an owner or admin who holds the seat in that organization directly (not through
a parent organization). Creating needs a fresh proof (`org_credential_create`: a passkey,
authenticator code or password for the signed-in person); revoking and disabling do not. A session
that signed in through the organization's own IdP is refused (`Refuse` in `route_policy.rs`).
Secrets appear once, in the answer that creates them, and are stored only as SHA-256 digests. At
most 25 live keys and 10 machine apps per organization; creating has its own limit of 20 an hour.

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/organizations/:org_id/api-keys` | GET | The keys, newest first: a short display, status, scopes, expiry. Never a secret |
| `/organizations/:org_id/api-keys` | POST | `{name, scopes, expires_in_days?}` (1 to 365, default 90; an expiry is required). `201 {key, api_key}`: the only time `key` appears |
| `/organizations/:org_id/api-keys/:key_id` | DELETE | Revoke. `204`, also for a key already revoked |
| `/organizations/:org_id/developer/scopes` | GET | The scopes a key or app may hold (the registry's, not retired). Platform admins manage the registry under `/admin/developer-scopes` |
| `/organizations/:org_id/machine-apps` | GET / POST | List; create `{name, scopes}` (`201 {machine_app}`; the client id is `m2m_<hex>`) |
| `/organizations/:org_id/machine-apps/:client_id` | PATCH / DELETE | `{name?, scopes?, disabled?}`; delete = disable and revoke. Disabling revokes the app's tokens |
| `/organizations/:org_id/machine-apps/:client_id/credentials` | POST | `{expires_in_days?}` (1 to 730, default 365; at most two live, so a secret rotates without downtime). `201 {secret, credential}` |
| `/organizations/:org_id/machine-apps/:client_id/credentials/:credential_id` | DELETE | Revoke one credential (this also ends every live token of the app; the other credential mints new ones) |

**Formats.** An API key is `tsk_<live|dev>_<id>.<secret>` and a machine-app secret is
`tsm_<live|dev>_<id>.<secret>`. The marker follows the deployment (`DEPLOYMENT_NAME`), and a
secret with the other marker is refused before any lookup. The prefix lets secret scanners find a
leak.

**Calling Treato ID with a key.** Send it as `Authorization: Bearer tsk_...` to `/developer/v1/*`
(today only [`GET /developer/v1/events`](#events-api)). The key needs the scope the route names
(`events:read`).

**Checking a key (for your service).** `POST /internal/api-keys/verify` with `{key}` (never in a
URL), behind a machine client's token with the scope `api_keys:verify`. The answer is `200 {valid: true,
key_id, name, organization_id, scopes, expires_at}` or `200 {valid: false}`: every reason for
`false` (unknown id, wrong secret, expired, revoked, organization not active, wrong marker) is the
same body. A storage failure is `503`, never `valid: false`. A caller may cache a positive answer
for at most 60 seconds. The route has its own limit (600 a minute per address).

**Machine-app tokens.** `POST /token` with `grant_type=client_credentials`, `client_id=m2m_...`,
`client_secret=tsm_...` and optionally `scope` (a subset of the app's). The token has
`iss = <issuer>/m2m`, `sub = m2m:<client_id>`, `aud = ["treato-api"]`, `azp`, `org_id`, `scope`,
and no `treato` block. Verify it with the JWKS and that issuer string. No user-facing verifier
accepts it: `verify_access_token`, backendgo and treato-chat pin the plain issuer, so a machine
token is refused there by design. Every refusal at `/token` is the same `401 invalid_client`.
Failures are counted per client id **and** address (10 in 15 minutes), so a stranger cannot lock an
integration out.

## Sending a person a sign-in link (for your service)

`POST /internal/sign-in-links` with `{user_id, client_id?, app_source?}`, behind a machine client's
token with the scope `sign_in_links:send`. Treato ID mails the existing magic link (15 minutes, once, the same
`one_time_tokens` store, template and per-address limit of 5 an hour as `POST /magic-link/send`)
to the account's **own verified e-mail** and answers `200 {sent: true}`. Nothing else comes back:
no link, no token, no address. So a service can start a sign-in for a person, never sign in as
one; only the person's mailbox sees the link. `client_id` and `app_source` (1 to 128 characters)
ride in the link and are carried to `POST /magic-link/verify`, as for the public send.

Any machine client holding the scope may call it. Refusals, each with its code in
`{error, message}`: `404 user_not_found`; `409 account_not_active` (suspended, merged or erased);
`409 no_verified_email` (no verified address that opens that account); `403 method_disabled`
(magic links are off in the sign-in experience); `429 rate_limited`; `503 email_not_configured`;
`502 send_failed`; `400 invalid_request`. It shares the strict internal bucket (30 a minute per
address). Audited as `User.SignInLink.Sent` with the machine client as actor and the user as
target, never an address; it fires no webhook. The console twin is
`POST /admin/users/:id/sign-in-link` (Console support and up). Design:
`docs/designs/sign-in-tokens.md`.

## Webhooks for an organization

An organization's own endpoint for its own events: members, invitations, roles, sign-in policy,
domains, directory sync and the owner-audience security notices. Design:
`docs/designs/org-webhooks.md`. Platform webhooks (the console's `/admin/webhooks`, for Treato's own
backend) are unchanged and still receive every event they select.

Routes, under `/organizations/:org_id/webhooks`, session cookie or bearer of a person who holds
`org:credentials:write` **directly** in that organization (an Owner or Admin seat; a parent
organization's administrator does not inherit it, and a session bound to the organization's own
identity provider is refused). A platform administrator can read these routes and acts in the
console instead.

| Route | What it does |
|-------|--------------|
| `GET /organizations/:org_id/webhooks` | `{webhooks, allowed_events, limit, can_send_personal_data}` |
| `POST /organizations/:org_id/webhooks` | `{url, events, include_pii?, enabled?, description?}` → `201`, with the signing secret (`whsec_...`), shown once. The route generates the secret; it never takes one |
| `GET`, `PATCH`, `DELETE /organizations/:org_id/webhooks/:id` | read, change `{url?, events?, enabled?, include_pii?, description?}`, delete (its deliveries go with it) |
| `POST .../:id/rotate-secret` | a new secret, shown once; queued deliveries are signed with it when next attempted |
| `POST .../:id/test` | one signed `Test` event, sent now; refused for a disabled or suspended hook |
| `GET .../:id/deliveries?cursor=&limit=` | newest first |
| `POST .../:id/deliveries/:delivery_id/replay` | queues the delivery again with a new delivery id. The payload is **built again** from the audit row with the hook's current `include_pii`, never copied from the stored one; `410 event_no_longer_available` when retention has removed the row |

Every write (create, change, delete, rotate, test, replay) spends a fresh step-up proof of the
purpose `org_webhook_change` in the `X-Treato-Step-Up` header: a passkey or the authenticator app,
**anchored for this organization** (send `organization_id` to `POST /account/step-up`); a code to a
phone or inbox never mints it. Refusals that do not depend on the proof (a bad URL, an event that
is not allowed, the cap, the owner rule) come first and leave the proof unspent.

Rules:

- **Events.** A hook names its events (at least one; an empty list is `400 events_required`).
  The choices are `Organization.Created`, `Organization.Data.Updated`,
  `Organization.Membership.Updated`, `Organization.Invitation.Created`,
  `Organization.Invitation.Accepted` and `Security.Alert`; anything else is
  `400 event_not_allowed`. `Security.Alert` also covers account and platform alerts for other
  hooks, so an organization hook is filtered again **by audit key**: it hears only the owner
  audience alerts about the organization (`sso_link_proofs_paused`, `owner_break_glass`, SSO change
  approved or removed, key changed, links carried, SP key rotated or revoked, domain approved,
  sign-in policy updated, setup-link events, directory events and `org_webhook_suspended`). It
  never hears the person-scoped SSO alerts (`sso_account_linked`, `sso_proof_failed`,
  `sso_link_removed`, `sso_links_deleted`, `sso_session_widened`), account alerts or any `User.*`,
  `Session.*`, `Application.*` or sign-in event.
- **Which organization.** A hook receives the events whose audit row names its organization **or a
  descendant of it**: an organization hears its departments and teams. The payload's `organization_id` is the
  organization the event is about, so **a child organization's event carries the child's id**, not
  the parent's. An event that names no organization is never delivered to an organization hook. An
  archived or suspended organization's hooks receive nothing, and their queued deliveries fail with
  `organization_inactive`.
- **Payload.** The same body as a platform webhook (`event`, `created_at`, `actor`, `targets`,
  `organization_id`, `metadata`, `audit_id`, `request_id`). Without `include_pii`, names, e-mail
  addresses, IP addresses and user agents are absent, and so are the request's country
  (`metadata.ip_country`) and, for a `Security.Alert`, everything in `metadata` but `alert`,
  `user_id` and `method`: you hear that something happened and read the details in the console.
- **Personal data (`include_pii`).** Only the organization's primary owner (`owner_id`) may set it,
  change the URL of a hook that has it, or switch such a hook back on (`403 owner_required`). An
  admin may turn it off.
- **Addresses.** `https` only, and never a loopback, private, link-local or metadata address, by
  literal or by name, in any environment (`400 invalid_webhook_url` when created; a delivery to such
  an address fails with `url is not allowed` and is checked again every time it is sent). Redirects are
  not followed.
- **Limits.** Five webhooks per organization (`409 webhook_limit_reached`) and 20 creates, tests and
  replays an hour per organization (`429 rate_limited`).
- **Delivery.** One delivery in flight per hook, and a worker pass serves platform hooks first and
  at most ten organization deliveries. Retries are 1 minute, 5 minutes, 30 minutes, 2 hours,
  6 hours and 24 hours. After **50 failed deliveries in a row** Treato ID suspends the hook
  (`suspended_by: "system"`) and e-mails the organization's owners; a platform administrator
  suspending a hook is the same state. A suspension is not the organization's to clear: nothing in
  these routes does it, and a suspended hook is neither tested nor replayed. Queued deliveries wait.

Responses carry `organization_id`, `suspended_at` and `suspended_by`. Audit events (the organization
sees them in its audit): `Organization.Webhook.Created`, `.Updated`, `.Deleted`, `.Tested`,
`.Replayed`, `.Secret.Rotated` and, from the worker, `.Suspended`; none records a URL or a secret and
none fires a hook.

## Events API

An ordered feed of the audit events that webhooks also carry. Each item has the id, the event name
and body of the webhook (without `include_pii`: no names, addresses or user agents), so the two
channels share one schema.

| Endpoint | Credential | Sees |
|----------|------------|------|
| `GET /internal/events` | a machine client's token with `events:read` | every hook event; `organization_id` optional. 120 a minute |
| `GET /developer/v1/events` | an organization's API key or machine-app token with `events:read` | only that organization, only the five `Organization.*` events (`Created`, `Data.Updated`, `Membership.Updated`, `Invitation.Created`, `Invitation.Accepted`) |

Query: `after` (a `next_cursor`), `range_start` (RFC 3339; not with `after`), `events` (comma list
of hook event names), `limit` (1 to 100, default 50). With neither `after` nor `range_start` the feed starts at
the oldest retained event. The answer is `{object: "list", data: [{id, event, created_at, data}],
next_cursor, has_more}`; store `next_cursor` after every page, including an empty one. Events come
oldest first and a reader that has seen a position has seen everything that will sort before it.
A cursor older than the audit retention floor is `410 cursor_expired` with `oldest_available`:
restart with `range_start`. A bad query is `400 invalid_request`.

## Log streams

An owner can push the audit log to Datadog, Splunk HEC or an HTTPS endpoint of their own. The
console has the Log streams page; the routes are under `/admin/log-streams` (`GET` for Admin;
`POST`, `PATCH`, `DELETE` and `POST .../:id/test` need the Owner role and a step-up proof,
`console_log_stream_change`). A stream starts at the audit head, sends in order, keeps a
checkpoint, retries with backoff and shows `failing` after five failures in a row. If it falls
behind the audit retention it skips ahead and records `LogStream.EventsLost`. A saved secret is
never returned, and changing a stream's endpoint needs a new secret in the same request. The
address must be `https`, carry no credentials and not resolve to a private or reserved address
(checked when saved and again at every send). `test` sends one marked event and says whether the
receiver took it; it moves no checkpoint.

## TypeScript client and OpenAPI

**The document.** `GET /openapi.json` (public, cached five minutes) is the OpenAPI 3.1 description
of the routes the apps call, plus `GET /developer/v1/events`. It is built from the
`#[utoipa::path]` annotations on the handlers. The same document is committed at
`packages/auth-client/openapi.json`; a test fails when the two differ, and
`UPDATE_OPENAPI=1 cargo test -p treato-api openapi` rewrites the file. A second document,
`packages/auth-client/openapi.internal.json`, holds the two routes only machine clients call
(`/internal/events`, `/internal/api-keys/verify`); no route serves it. Console and `/admin/*`
routes are not in either. Tests fail when a route under the apps' prefixes is not documented, or a
documented path is not a route. There is no Swagger UI (its assets come from a CDN that the
content security policy would block).

**The package.** `packages/auth-client` is published to GitHub Packages as
`@treato-private-limited/auth-client`; apps alias it so imports read `@treato/auth-client`, and pin
the exact version:

```json
// package.json of an app
"dependencies": { "@treato/auth-client": "npm:@treato-private-limited/auth-client@0.1.0" }
```
```ini
# .npmrc of an app (and the same token as a secret in EAS and Dokploy)
@treato-private-limited:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${NODE_AUTH_TOKEN}
```

```ts
import { createAuthClient, identify, getProfile, AuthApiError } from '@treato/auth-client';

const auth = createAuthClient({
  baseUrl: 'https://auth.treatoapp.com',
  getTokens: () => store.tokens,            // { accessToken, refreshToken } or null
  setTokens: (t) => { store.tokens = t; },   // the refresh token rotates: keep both
  onSessionExpired: () => signOut(),
});
const { data } = await identify({ client: auth.client, body: { identifier }, throwOnError: true });
```

- **Errors.** A failed call rejects with `AuthApiError` (with `throwOnError: true`). Its `kind` says
  which body arrived: `health` (`{error: {code, message}}`, the `/v1/security/*` routes), `coded`
  (`{error: code, message}`), `oauth` (`{error, error_description}`), `plain` (`{error: message}`,
  no code), `empty` (no body: a 401, 403 or 429 from a middleware layer; `retryAfterSeconds` is
  read from `Retry-After`) or `unknown`. An OAuth error without a description has the plain
  shape and reads as `plain`.
- **Refresh.** `auth.refresh()` is single-flight: callers that arrive while a refresh runs share
  it. A request that carries `X-Treato-Client` (the client sends it unless `clientHeader: false`)
  and meets `401 token_stale` is answered with one refresh and one retry; the retry's answer is
  final. The backend sends `token_stale` only to requests with that header. A browser that calls
  treato-auth directly must set `clientHeader: false` for now: treato-auth's CORS list does not
  allow `x-treato-client`.
- **Zod.** The generated schemas are exported as `schemas` (`schemas.zIdentifyResponse`, ...). They
  import `zod/v4`, which Zod 3.25 and later and Zod 4 both serve, so the peer range is
  `^3.25.0 || ^4.0.0`. The calls themselves do not validate responses.
- **Build and test.** `cd packages/auth-client && npm ci && npm run build && npm test`.
  `scripts/e2e.sh` also runs the package against a running server (identify, password sign-in,
  refresh, logout and the OTP refusals), and `packages/auth-client/expo-check` runs the built
  package under the `jest-expo` preset. No SMS or mail provider runs in the e2e server, so an OTP
  sign-in that succeeds is not covered.
- **Publishing.** Pushing a tag `auth-client-v<version>` (the version in `package.json`) runs
  `.github/workflows/auth-client.yml`, which builds, tests and publishes with `GITHUB_TOKEN`.
  Nothing has been published yet.

## Machine clients

Your own services call the `/internal/*` routes (erase an account, spend a step-up proof,
provision organizations, memberships and global roles, check an API key, read the event feed) with
a client-credentials token of a **machine client**: a confidential, first-party OAuth client with
no redirect URIs. No client id is special; grant a scope to a machine client to open its routes
to that client:

| Scope | Opens |
|-------|-------|
| `internal:erase` | `POST /internal/users/:id/erase` |
| `internal:read` | `GET /internal/users/:id/erasure` |
| `internal:step_up` | `POST /internal/step-up/consume` |
| `users:read` | `GET /internal/users/:id` |
| `sign_in_links:send` | `POST /internal/sign-in-links` |
| `directory:write` | `POST /internal/organizations`, `PUT`/`DELETE /internal/organizations/:id/members/:user_id`, the membership reads |
| `directory:read` | `GET /internal/users/:id/memberships`, `POST /internal/users/memberships/bulk` |
| `global_roles:write` | `PUT /internal/users/:id/global-roles`, `POST /internal/users/global-roles/bulk` |
| `api_keys:verify` | `POST /internal/api-keys/verify` |
| `events:read` | `GET /internal/events` |

Bodies, answers and limits: `docs/src/advanced/machine-clients.md`.

## Scopes

| Scope | What it grants |
|-------|---------------|
| `openid` | ID token with `sub` claim |
| `profile` | `name`, `picture` in ID token and userinfo |
| `email` | `email`, `email_verified` in ID token and userinfo |
| `offline_access` | Refresh token for long-lived sessions |

## Client Types

| Type | Use case | Secret? | PKCE? |
|------|----------|---------|-------|
| `public` | SPAs, mobile apps, CLIs | No | Required (S256) |
| `confidential` | Server-side apps | Yes | Optional but recommended |

## Token Lifetimes

| Token | Default TTL | Configurable |
|-------|-------------|--------------|
| Access token | 15 minutes | `jwt.access_token_ttl_secs` |
| Refresh token | 30 days | `jwt.refresh_token_ttl_secs` |
| Authorization code | 10 minutes | Hardcoded |
| ID token | Same as access token | Follows access token TTL |

## Integration Examples

### Next.js (Server-Side)

```typescript
// app/api/auth/callback/route.ts
import { NextRequest, NextResponse } from 'next/server';

const TREATO_AUTH_URL = process.env.TREATO_AUTH_URL; // https://accounts.yourdomain.com
const CLIENT_ID = process.env.TREATO_CLIENT_ID;
const CLIENT_SECRET = process.env.TREATO_CLIENT_SECRET;
const REDIRECT_URI = process.env.TREATO_REDIRECT_URI;

export async function GET(req: NextRequest) {
  const code = req.nextUrl.searchParams.get('code');
  const state = req.nextUrl.searchParams.get('state');

  // Verify state matches what you stored in the session/cookie

  // Exchange code for tokens
  const tokenRes = await fetch(`${TREATO_AUTH_URL}/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      client_secret: CLIENT_SECRET,
    }),
  });

  const tokens = await tokenRes.json();
  // tokens.access_token, tokens.id_token, tokens.refresh_token

  // Get user info
  const userRes = await fetch(`${TREATO_AUTH_URL}/userinfo`, {
    headers: { Authorization: `Bearer ${tokens.access_token}` },
  });
  const user = await userRes.json();
  // user.sub, user.name, user.email, user.email_verified

  // Create your app session, set cookies, redirect to dashboard
  // ...
}
```

### React SPA (Public Client with PKCE)

```typescript
// Generate PKCE challenge
async function generatePKCE() {
  const verifier = crypto.randomUUID() + crypto.randomUUID();
  const encoder = new TextEncoder();
  const data = encoder.encode(verifier);
  const hash = await crypto.subtle.digest('SHA-256', data);
  const challenge = btoa(String.fromCharCode(...new Uint8Array(hash)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return { verifier, challenge };
}

// Start login
async function login() {
  const { verifier, challenge } = await generatePKCE();
  const state = crypto.randomUUID();

  // Store verifier and state in sessionStorage
  sessionStorage.setItem('pkce_verifier', verifier);
  sessionStorage.setItem('oauth_state', state);

  const params = new URLSearchParams({
    response_type: 'code',
    client_id: 'my-spa',
    redirect_uri: window.location.origin + '/callback',
    scope: 'openid profile email',
    state,
    code_challenge: challenge,
    code_challenge_method: 'S256',
  });

  window.location.href = `${TREATO_AUTH_URL}/authorize?${params}`;
}

// Handle callback
async function handleCallback() {
  const params = new URLSearchParams(window.location.search);
  const code = params.get('code');
  const state = params.get('state');

  // Verify state
  if (state !== sessionStorage.getItem('oauth_state')) {
    throw new Error('State mismatch');
  }

  const verifier = sessionStorage.getItem('pkce_verifier');

  const res = await fetch(`${TREATO_AUTH_URL}/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: window.location.origin + '/callback',
      client_id: 'my-spa',
      code_verifier: verifier,
    }),
  });

  const tokens = await res.json();
  // Store tokens, redirect to app
}
```

### Mobile App (React Native / Expo)

```typescript
import * as AuthSession from 'expo-auth-session';
import * as WebBrowser from 'expo-web-browser';

const discovery = {
  authorizationEndpoint: `${TREATO_AUTH_URL}/authorize`,
  tokenEndpoint: `${TREATO_AUTH_URL}/token`,
  userInfoEndpoint: `${TREATO_AUTH_URL}/userinfo`,
};

const redirectUri = AuthSession.makeRedirectUri({ scheme: 'myapp' });

const [request, response, promptAsync] = AuthSession.useAuthRequest(
  {
    clientId: 'my-mobile-app',
    scopes: ['openid', 'profile', 'email', 'offline_access'],
    redirectUri,
    usePKCE: true,
  },
  discovery
);

// Trigger login
await promptAsync();

// Exchange code in response.params.code for tokens
```

### Go Backend

```go
import "golang.org/x/oauth2"

var oauthConfig = &oauth2.Config{
    ClientID:     "my-go-app",
    ClientSecret: "secret-from-registration",
    RedirectURL:  "http://localhost:8080/callback",
    Scopes:       []string{"openid", "profile", "email"},
    Endpoint: oauth2.Endpoint{
        AuthURL:  "https://accounts.yourdomain.com/authorize",
        TokenURL: "https://accounts.yourdomain.com/token",
    },
}

// Redirect to login
func handleLogin(w http.ResponseWriter, r *http.Request) {
    state := generateRandomState()
    // Store state in session
    url := oauthConfig.AuthCodeURL(state)
    http.Redirect(w, r, url, http.StatusTemporaryRedirect)
}

// Handle callback
func handleCallback(w http.ResponseWriter, r *http.Request) {
    // Verify state
    code := r.URL.Query().Get("code")
    token, err := oauthConfig.Exchange(r.Context(), code)
    // token.AccessToken, token.RefreshToken
    // Extract ID token from token.Extra("id_token")
}
```

## Token Introspection (for resource servers)

If your backend needs to validate tokens from Treato ID without decoding JWTs locally:

```bash
curl -X POST https://your-treato-id-instance/token/introspect \
  -d "token=eyJ..."
```

```json
{
  "active": true,
  "scope": "openid profile email",
  "client_id": "my-app",
  "username": "john@example.com",
  "token_type": "access_token",
  "exp": 1700000000,
  "sub": "550e8400-e29b-41d4-a716-446655440000",
  "iss": "https://accounts.yourdomain.com"
}
```

## Token Revocation

```bash
curl -X POST https://your-treato-id-instance/token/revoke \
  -d "token=refresh-token-here"
```

Always returns 200 OK per RFC 7009.

## OIDC Auto-Discovery

Any OIDC-compatible library can auto-configure itself from:

```
https://your-treato-id-instance/.well-known/openid-configuration
```

This works with:
- NextAuth.js / Auth.js (`providers: [{ issuer: "https://..." }]`)
- Passport.js (`passport-openidconnect`)
- Treato ID Security (Java)
- `golang.org/x/oauth2` with OIDC
- Any library that supports OIDC discovery

## Security Notes

- PKCE (S256) is strongly recommended for all clients, required for public clients
- Authorization codes are single-use and expire in 10 minutes
- Refresh tokens are stored as SHA-256 hashes
- Client secrets are stored as SHA-256 hashes (never in plaintext)
- All passwords are hashed with Argon2id
- Rate limiting is applied to auth endpoints (10 req/min)
- Account lockout after 5 failed login attempts (configurable)
- TOTP, passkeys (WebAuthn), and backup codes for MFA
- Audit logging for all security-sensitive operations
