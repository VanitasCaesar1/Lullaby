# Management API

The console's API (`/admin/*`, `/clients*`) is also the management API. A person reaches it through the console's
browser session; a script, a CI job or an infrastructure-as-code tool reaches it with a **management key**:

```bash
curl -H "Authorization: Bearer $LULLABY_MANAGEMENT_KEY" https://id.example.com/clients
```

Every route keeps its request and response shapes; a key only changes who is calling. The routes a key can reach are
described in `packages/auth-client/openapi.management.json` (the management keys and applications in full) and in the
tables below.

## Creating a key

An Owner creates keys in the console under **Management keys** (or with `POST /admin/management-keys` from the
console session). Creating one needs a step-up proof (`console_management_key_change`).

| Field | Meaning |
|---|---|
| `name` | What the key is for, 1 to 100 characters ("terraform", "nightly user sync") |
| `scopes` | One or more of the scopes below |
| `expires_in_days` | 1 to 365, default 90. Every key expires |

The answer carries the secret once, `lsa_<live|dev>_<id>.<secret>`; store it in your secret manager. Lullaby keeps
only a SHA-256 digest of the secret and its last four characters. A `live` key is refused by a development deployment
and a `dev` key by production. `GET /admin/management-keys` lists every key with its scopes, expiry, last use (to the
minute) and status (`active`, `expired`, `revoked`); `DELETE /admin/management-keys/:id` revokes one at once. A
deployment holds at most 50 live keys. A key can never list, create or revoke keys.

## Who a key is

A key acts as the Owner who created it, **capped at the Admin console role**: it can never call an Owner-only route
(deleting users, console roles, signing keys, log streams, impersonation), and an account that holds a console role is
out of its reach, as it is for an Admin. It stops working as soon as its creator is suspended, erased or loses their
console role; create keys from an account meant to last. A key has no session and no second factor, so it never holds
a step-up proof: which gated actions it may take is decided by its scopes alone (below).

## Scopes

| Scope | Routes |
|---|---|
| `admin:read` | Every `GET` the Read-only console role may call: settings, applications, aggregates. No person-level data |
| `admin:users` | `/admin/users*`, `/admin/sessions*`: read, create, invite, unlock, suspend and reactivate, metadata, sign out everywhere |
| `admin:clients` | `/clients*` (including dynamic registration), `/admin/clients/:id/rotate-secret`, `/admin/clients/:id/jwt-template` |
| `admin:organizations` | `/admin/organizations*`: list, read, metadata, the MFA requirement, an organization's branding |
| `admin:branding` | `/admin/branding*`, `/admin/clients/:id/branding` |
| `admin:messaging` | `/admin/messaging*`: the email and SMS providers |
| `admin:settings` | `/admin/sign-in-experience`, `/admin/webhooks*`, `/admin/upstream-providers*`, `/admin/developer-scopes*`, `/admin/global-roles*`, `/admin/organization-scopes*`, `/admin/organization-roles*`, `/admin/retention*` |

An area scope covers every method of its routes, reads included. Everything else (the audit log and its export,
security events, signing keys, secrets, log streams, impersonation, LDAP, the OpenFGA mirror, incidents, erasure jobs,
the privacy queues, metrics) is not reachable with a key. `POST /admin/users/:id/sign-in-link` is never reachable,
whatever the scopes: it hands out a way into someone's account.

A route outside the key's scopes answers `403 {"error": "insufficient_scope"}`; a route its creator's role no longer
reaches, `403 {"error": "console_role_required"}`; a bad, revoked or expired key, or one whose creator lost console
access, `401 {"error": "invalid_management_key"}`.

## Step-up gated actions

In the console, destructive actions need a step-up proof. A key cannot produce one, so each gated purpose is either
open to a scope or closed to every key. This holds whatever `CONSOLE_STEP_UP_REQUIRED` says: turning the console's
proofs off does not open a closed purpose to keys.

| Purpose | Open to keys holding |
|---|---|
| `console_client_change`, `console_client_delete` (change or delete an app, create a first-party one) | `admin:clients` |
| `console_secret_rotate` (an app's or a webhook's secret; the route decides which) | `admin:clients` or `admin:settings` |
| `console_branding_change` | `admin:branding` (the deployment's and apps' branding) or `admin:organizations` (an organization's) |
| `console_messaging_change` | `admin:messaging` |
| `console_sign_in_experience_change`, `console_webhook_change`, `console_upstream_change`, `console_developer_scope_change`, `console_access_catalog_change` | `admin:settings` |
| `console_user_ban` (suspend), `console_sessions_revoke_all` | `admin:users` |
| `console_metadata_change` | `admin:users` (a user's) or `admin:organizations` (an organization's) |
| `console_org_mfa_change` | `admin:organizations` |
| Every other purpose: deleting a user, changing an email or phone, a password reset, removing a factor, a verification change, exporting users, the minor flag, console roles, impersonation, signing keys, log streams, retention, organization ownership, SSO and SP keys, organization roles, the authorization mirror, consent notices, cancelling an erasure, restoring an organization | No key |

A closed purpose answers `403 {"error": "management_key_not_allowed"}`. Do those in the console.

## Audit

Every change made with a key is recorded twice: the route's own event, with the key's id in its metadata
(`management_key_id`), and `ManagementKey.Used` with the method, the route template and the status. The actor of both
is the key's creator (`admin`). Creating and revoking a key record `ManagementKey.Created` and `ManagementKey.Revoked`.
Reads are not audited (as in the console), but each use moves the key's `last_used_at`.

## Rate limits

A key request counts against the console's per-address budget (30 requests a minute) and against the key's own,
120 requests a minute; past either it answers `429 rate_limited` with `retry_after` and `Retry-After` (see [Rate limiting](rate-limiting.md#when-a-limit-is-hit)).

## Example: an application as code

```bash
KEY=$LULLABY_MANAGEMENT_KEY   # scopes: admin:clients
curl -sf -X POST https://id.example.com/clients \
  -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"client_id":"shop-web","name":"Shop","client_type":"confidential",
       "redirect_uris":["https://shop.example.com/api/auth/callback"],
       "scopes":["openid","profile","email","offline_access"]}'
# later, a change (no step-up proof: admin:clients opens console_client_change)
curl -sf -X PUT https://id.example.com/clients/shop-web \
  -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"name":"Shop","redirect_uris":["https://shop.example.com/api/auth/callback"],
       "scopes":["openid","profile","email","offline_access"]}'
```

Clients declared in `config.toml` (`[[clients]]`, see [OAuth clients](./custom-clients.md)) are the other way to keep
applications as code; a configured client's declared fields come back at every boot, so manage each client one way.
